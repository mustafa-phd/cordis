use crate::error::{IntegrityError, to_arr};
#[cfg(any(feature = "ledger", feature = "pqc"))]
use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

pub const BLAKE3_HASH_LEN: usize = 32;
pub const SHA256_HASH_LEN: usize = 32;
pub const SHA384_HASH_LEN: usize = 48;
pub const SHA512_HASH_LEN: usize = 64;
#[inline]
pub fn blake3_hash(d: &[u8]) -> Blake3Hash {
  Blake3Hash(*blake3::hash(d).as_bytes())
}

/// Pure-Rust FIPS 180-4 SHA-256 (`#![forbid(unsafe_code)]`, `no_std`-compatible).
pub fn sha256_bytes(data: &[u8]) -> [u8; SHA256_HASH_LEN] {
  const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  #[inline(always)]
  fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (dst, src) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
      *dst = u32::from_be_bytes(*src);
    }
    for i in 16..64 {
      let (w15, w2) = (w[i - 15], w[i - 2]);
      let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
      let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
      w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
      let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
      let ch = g ^ (e & (f ^ g));
      let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
      let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
      let maj = (a & (b | c)) | (b & c);
      let t2 = s0.wrapping_add(maj);
      hh = g;
      g = f;
      f = e;
      e = d.wrapping_add(t1);
      d = c;
      c = b;
      b = a;
      a = t1.wrapping_add(t2);
    }
    for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
      *slot = slot.wrapping_add(delta);
    }
  }
  let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  let (blocks, rem) = data.as_chunks::<64>();
  for block in blocks {
    compress(&mut h, block);
  }
  let mut tail = [0u8; 128];
  tail[..rem.len()].copy_from_slice(rem);
  tail[rem.len()] = 0x80;
  let total_tail = if rem.len() < 56 { 64 } else { 128 };
  tail[total_tail - 8..total_tail].copy_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
  for block in tail[..total_tail].as_chunks::<64>().0 {
    compress(&mut h, block);
  }
  let mut out = [0u8; SHA256_HASH_LEN];
  for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
    *dst = word.to_be_bytes();
  }
  out
}

fn sha512_core(data: &[u8], mut h: [u64; 8]) -> [u64; 8] {
  const K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242,
    0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f,
    0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
    0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec, 0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915,
    0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
  ];
  #[inline(always)]
  fn compress(h: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (dst, src) in w[..16].iter_mut().zip(block.as_chunks::<8>().0) {
      *dst = u64::from_be_bytes(*src);
    }
    for i in 16..80 {
      let (w15, w2) = (w[i - 15], w[i - 2]);
      let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
      let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
      w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..80 {
      let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
      let ch = g ^ (e & (f ^ g));
      let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
      let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
      let maj = (a & (b | c)) | (b & c);
      let t2 = s0.wrapping_add(maj);
      hh = g;
      g = f;
      f = e;
      e = d.wrapping_add(t1);
      d = c;
      c = b;
      b = a;
      a = t1.wrapping_add(t2);
    }
    for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
      *slot = slot.wrapping_add(delta);
    }
  }
  let (blocks, rem) = data.as_chunks::<128>();
  for block in blocks {
    compress(&mut h, block);
  }
  let mut tail = [0u8; 256];
  tail[..rem.len()].copy_from_slice(rem);
  tail[rem.len()] = 0x80;
  let total_tail = if rem.len() < 112 { 128 } else { 256 };
  tail[total_tail - 16..total_tail].copy_from_slice(&((data.len() as u128).wrapping_mul(8)).to_be_bytes());
  for block in tail[..total_tail].as_chunks::<128>().0 {
    compress(&mut h, block);
  }
  h
}

/// Pure-Rust FIPS 180-4 SHA-384 (`#![forbid(unsafe_code)]`, `no_std`-compatible).
pub fn sha384_bytes(data: &[u8]) -> [u8; SHA384_HASH_LEN] {
  const IV: [u64; 8] = [0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939, 0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4];
  let h = sha512_core(data, IV);
  let mut out = [0u8; SHA384_HASH_LEN];
  for (dst, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(h) {
    *dst = word.to_be_bytes();
  }
  out
}

/// Pure-Rust FIPS 180-4 SHA-512 (`#![forbid(unsafe_code)]`, `no_std`-compatible).
pub fn sha512_bytes(data: &[u8]) -> [u8; SHA512_HASH_LEN] {
  const IV: [u64; 8] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
  let h = sha512_core(data, IV);
  let mut out = [0u8; SHA512_HASH_LEN];
  for (dst, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(h) {
    *dst = word.to_be_bytes();
  }
  out
}
#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
  blake3::Hash::from(*a) == blake3::Hash::from(*b)
}
#[inline]
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut diff = 0u8;
  for (&x, &y) in a.iter().zip(b.iter()) {
    diff |= x ^ y;
  }
  core::hint::black_box(diff) == 0
}
#[derive(Clone, Copy, Eq, Default, PartialOrd, Ord, serde::Serialize)]
#[repr(transparent)]
pub struct Blake3Hash([u8; BLAKE3_HASH_LEN]);
struct Blake3HashVisitor;
impl<'de> serde::de::Visitor<'de> for Blake3HashVisitor {
  type Value = Blake3Hash;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("32-byte BLAKE3 hash")
  }
  #[inline(always)]
  fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
    let arr: [u8; BLAKE3_HASH_LEN] = v.try_into().map_err(|_| E::invalid_length(v.len(), &self))?;
    Ok(Blake3Hash(arr))
  }
  #[inline(always)]
  fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    <[u8; BLAKE3_HASH_LEN] as serde::Deserialize>::deserialize(d).map(Blake3Hash)
  }
}
impl<'de> serde::Deserialize<'de> for Blake3Hash {
  #[inline(always)]
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    d.deserialize_newtype_struct("Blake3Hash", Blake3HashVisitor)
  }
}
impl core::hash::Hash for Blake3Hash {
  #[inline(always)]
  fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
    let w = |i: usize| u64::from_ne_bytes([self.0[i], self.0[i + 1], self.0[i + 2], self.0[i + 3], self.0[i + 4], self.0[i + 5], self.0[i + 6], self.0[i + 7]]);
    state.write_u64((w(0) ^ w(8)) ^ (w(16) ^ w(24)));
  }
}
impl Blake3Hash {
  pub const ZERO: Self = Self([0u8; BLAKE3_HASH_LEN]);
  pub const fn from_bytes(b: [u8; BLAKE3_HASH_LEN]) -> Self {
    Self(b)
  }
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
    crate::codec::decode_hex_array::<BLAKE3_HASH_LEN>(h).map(Self).map_err(IntegrityError::InvalidHex)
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
    f.write_str(blake3::Hash::from(self.0).to_hex().as_str())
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
pub fn ser_blake3_hex<S: serde::Serializer>(hash: &Blake3Hash, s: S) -> Result<S::Ok, S::Error> {
  s.serialize_str(&hash.to_hex())
}
pub fn ser_opt_blake3_hex<S: serde::Serializer>(hash: &Option<Blake3Hash>, s: S) -> Result<S::Ok, S::Error> {
  match hash {
    Some(h) => s.serialize_str(&h.to_hex()),
    None => s.serialize_none(),
  }
}
pub fn ser_blake3_hex_slice<S: serde::Serializer>(hashes: &[Blake3Hash], s: S) -> Result<S::Ok, S::Error> {
  use serde::ser::SerializeSeq;
  let mut seq = s.serialize_seq(Some(hashes.len()))?;
  for h in hashes {
    seq.serialize_element(&h.to_hex())?;
  }
  seq.end()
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
  pub fn new_keyed(key: &[u8; BLAKE3_HASH_LEN]) -> Self {
    Self { inner: blake3::Hasher::new_keyed(key) }
  }
  #[inline]
  pub fn update(&mut self, i: &[u8]) -> &mut Self {
    self.inner.update(i);
    self
  }
  #[inline]
  pub fn update_len_prefixed(&mut self, i: &[u8]) -> &mut Self {
    self.inner.update(&(i.len() as u64).to_le_bytes()).update(i);
    self
  }
  pub fn update_postcard<T: serde::Serialize + ?Sized>(&mut self, value: &T) -> Result<(), postcard::Error> {
    postcard::serialize_with_flavor(value, Blake3HashFlavor::new(self))
  }
  #[inline]
  pub fn finalize(&self) -> Blake3Hash {
    Blake3Hash(*self.inner.finalize().as_bytes())
  }
}
/// Generates pseudorandom output using BLAKE3 keyed XOF and replaces `key` with fresh key material
/// derived from the same XOF stream (fast key erasure), zeroizing intermediate key buffers.
pub fn blake3_xof_rekey_fill(key: &mut [u8; BLAKE3_HASH_LEN], domain: &[u8], out: &mut [u8]) {
  use zeroize::Zeroize;
  let mut hasher = blake3::Hasher::new_keyed(key);
  if !domain.is_empty() {
    hasher.update(domain);
  }
  let mut reader = hasher.finalize_xof();
  let mut next_key = [0u8; BLAKE3_HASH_LEN];
  reader.fill(&mut next_key);
  reader.fill(out);
  key.zeroize();
  *key = next_key;
  next_key.zeroize();
}
fn buffered_write<const N: usize>(buf: &mut [u8; N], len: &mut usize, data: &[u8], flush: impl FnOnce(&[u8], Option<&[u8]>)) {
  if data.len() <= N - *len {
    buf[*len..*len + data.len()].copy_from_slice(data);
    *len += data.len();
    return;
  }
  let prev = core::mem::replace(len, 0);
  if data.len() < N {
    flush(&buf[..prev], None);
    buf[..data.len()].copy_from_slice(data);
    *len = data.len();
  } else {
    flush(&buf[..prev], Some(data));
  }
}
fn flush_into_hasher(h: &mut blake3::Hasher, prev: &[u8], direct: Option<&[u8]>) {
  (!prev.is_empty()).then(|| h.update(prev));
  direct.into_iter().for_each(|d| _ = h.update(d));
}
#[derive(Debug)]
pub struct Blake3HashFlavor<'a> {
  hasher: &'a mut Blake3Hasher,
  buf: [u8; 64],
  len: usize,
}
impl<'a> Blake3HashFlavor<'a> {
  pub fn new(hasher: &'a mut Blake3Hasher) -> Self {
    Self { hasher, buf: [0u8; 64], len: 0 }
  }
}
impl postcard::ser_flavors::Flavor for Blake3HashFlavor<'_> {
  type Output = ();
  #[inline]
  fn try_push(&mut self, data: u8) -> postcard::Result<()> {
    (self.len >= self.buf.len()).then(|| (self.hasher.inner.update(&self.buf), self.len = 0));
    (self.buf[self.len], self.len) = (data, self.len + 1);
    Ok(())
  }
  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
    buffered_write(&mut self.buf, &mut self.len, data, |p, d| flush_into_hasher(&mut self.hasher.inner, p, d));
    Ok(())
  }
  fn finalize(self) -> postcard::Result<()> {
    flush_into_hasher(&mut self.hasher.inner, &self.buf[..self.len], None);
    Ok(())
  }
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) struct StackBlake3Hasher<const N: usize> {
  buf: [u8; N],
  len: usize,
  hasher: Option<Box<blake3::Hasher>>,
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
impl<const N: usize> StackBlake3Hasher<N> {
  pub(crate) fn new() -> Self {
    Self { buf: [0u8; N], len: 0, hasher: None }
  }
  #[cold]
  fn spill_update(hasher: &mut Option<Box<blake3::Hasher>>, prev: &[u8], direct: Option<&[u8]>) {
    flush_into_hasher(hasher.get_or_insert_with(|| Box::new(blake3::Hasher::new())), prev, direct);
  }
  pub(crate) fn update(&mut self, data: &[u8]) {
    buffered_write(&mut self.buf, &mut self.len, data, |p, d| Self::spill_update(&mut self.hasher, p, d));
  }
  pub(crate) fn update_len_prefixed(&mut self, data: &[u8]) {
    self.update(&(data.len() as u64).to_le_bytes());
    self.update(data);
  }
  pub(crate) fn finalize(self) -> Blake3Hash {
    self.hasher.map_or_else(|| blake3_hash(&self.buf[..self.len]), |mut h| (flush_into_hasher(&mut h, &self.buf[..self.len], None), Blake3Hash(*h.finalize().as_bytes())).1)
  }
}
#[cfg(feature = "ledger")]
impl<const N: usize> postcard::ser_flavors::Flavor for StackBlake3Hasher<N> {
  type Output = Blake3Hash;
  fn try_push(&mut self, data: u8) -> postcard::Result<()> {
    self.try_extend(&[data])
  }
  fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
    self.update(data);
    Ok(())
  }
  fn finalize(self) -> postcard::Result<Blake3Hash> {
    Ok(StackBlake3Hasher::finalize(self))
  }
}
