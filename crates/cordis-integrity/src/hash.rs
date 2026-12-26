use alloc::string::{String, ToString};
use core::fmt;

use crate::error::{IntegrityError, to_arr};

pub const BLAKE3_HASH_LEN: usize = 32;

#[inline]
pub fn blake3_hash(d: &[u8]) -> Blake3Hash {
  Blake3Hash(*blake3::hash(d).as_bytes())
}

#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
  blake3::Hash::from(*a) == blake3::Hash::from(*b)
}

#[allow(clippy::derived_hash_with_manual_eq)]
#[derive(Clone, Copy, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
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
  #[inline]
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
impl Ord for Blake3Hash {
  #[inline]
  fn cmp(&self, o: &Self) -> core::cmp::Ordering {
    let a = self.0.as_chunks::<8>().0;
    let b = o.0.as_chunks::<8>().0;
    u64::from_be_bytes(a[0])
      .cmp(&u64::from_be_bytes(b[0]))
      .then_with(|| u64::from_be_bytes(a[1]).cmp(&u64::from_be_bytes(b[1])))
      .then_with(|| u64::from_be_bytes(a[2]).cmp(&u64::from_be_bytes(b[2])))
      .then_with(|| u64::from_be_bytes(a[3]).cmp(&u64::from_be_bytes(b[3])))
  }
}
impl PartialOrd for Blake3Hash {
  #[inline]
  fn partial_cmp(&self, o: &Self) -> Option<core::cmp::Ordering> {
    Some(self.cmp(o))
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
  #[inline]
  pub fn new() -> Self {
    Self::default()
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
  #[inline]
  pub fn update_postcard<T: serde::Serialize + ?Sized>(&mut self, value: &T) -> Result<(), postcard::Error> {
    postcard::serialize_with_flavor(value, Blake3HashFlavor::new(self))
  }
  #[inline]
  pub fn finalize(&self) -> Blake3Hash {
    Blake3Hash(*self.inner.finalize().as_bytes())
  }
}

/// Streaming `postcard` serialization flavor that buffers and feeds canonical bytes directly into a [`Blake3Hasher`].
#[derive(Debug)]
pub struct Blake3HashFlavor<'a> {
  hasher: &'a mut Blake3Hasher,
  buf: [u8; 64],
  len: usize,
}

impl<'a> Blake3HashFlavor<'a> {
  #[inline]
  pub fn new(hasher: &'a mut Blake3Hasher) -> Self {
    Self { hasher, buf: [0u8; 64], len: 0 }
  }
  #[inline]
  fn flush(&mut self) {
    if self.len > 0 {
      self.hasher.inner.update(&self.buf[..self.len]);
      self.len = 0;
    }
  }
}

impl postcard::ser_flavors::Flavor for Blake3HashFlavor<'_> {
  type Output = ();
  #[inline]
  fn try_push(&mut self, data: u8) -> postcard::Result<()> {
    if self.len >= self.buf.len() {
      self.hasher.inner.update(&self.buf);
      self.len = 0;
    }
    self.buf[self.len] = data;
    self.len += 1;
    Ok(())
  }
  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
    let rem = self.buf.len() - self.len;
    if data.len() <= rem {
      self.buf[self.len..self.len + data.len()].copy_from_slice(data);
      self.len += data.len();
    } else {
      self.flush();
      if data.len() < self.buf.len() {
        self.buf[..data.len()].copy_from_slice(data);
        self.len = data.len();
      } else {
        self.hasher.inner.update(data);
      }
    }
    Ok(())
  }
  #[inline]
  fn finalize(mut self) -> postcard::Result<Self::Output> {
    self.flush();
    Ok(())
  }
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) struct StackBlake3Hasher<const N: usize> {
  buf: [u8; N],
  len: usize,
  hasher: Option<alloc::boxed::Box<blake3::Hasher>>,
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
impl<const N: usize> StackBlake3Hasher<N> {
  #[inline]
  pub(crate) fn new() -> Self {
    Self { buf: [0u8; N], len: 0, hasher: None }
  }

  #[cold]
  fn flush_to_hasher(&mut self) {
    let h = self.hasher.get_or_insert_with(|| alloc::boxed::Box::new(blake3::Hasher::new()));
    if self.len > 0 {
      h.update(&self.buf[..self.len]);
      self.len = 0;
    }
  }

  #[cfg(feature = "ledger")]
  #[inline]
  fn push(&mut self, data: u8) {
    if self.len >= N {
      self.flush_to_hasher();
    }
    self.buf[self.len] = data;
    self.len += 1;
  }

  #[inline]
  pub(crate) fn update(&mut self, data: &[u8]) {
    let rem = N - self.len;
    if data.len() <= rem {
      self.buf[self.len..self.len + data.len()].copy_from_slice(data);
      self.len += data.len();
    } else {
      self.flush_to_hasher();
      if data.len() < N {
        self.buf[..data.len()].copy_from_slice(data);
        self.len = data.len();
      } else if let Some(h) = self.hasher.as_mut() {
        h.update(data);
      }
    }
  }

  #[cfg(feature = "ledger")]
  #[inline]
  pub(crate) fn update_len_prefixed(&mut self, data: &[u8]) {
    self.update(&(data.len() as u64).to_le_bytes());
    self.update(data);
  }

  #[inline]
  pub(crate) fn finalize(self) -> Blake3Hash {
    match self.hasher {
      Some(mut h) => {
        if self.len > 0 {
          h.update(&self.buf[..self.len]);
        }
        Blake3Hash(*h.finalize().as_bytes())
      }
      None => blake3_hash(&self.buf[..self.len]),
    }
  }
}

#[cfg(feature = "ledger")]
struct StackPostcardHashFlavor(StackBlake3Hasher<256>);

#[cfg(feature = "ledger")]
impl postcard::ser_flavors::Flavor for StackPostcardHashFlavor {
  type Output = Blake3Hash;
  #[inline]
  fn try_push(&mut self, data: u8) -> postcard::Result<()> {
    self.0.push(data);
    Ok(())
  }
  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
    self.0.update(data);
    Ok(())
  }
  #[inline]
  fn finalize(self) -> postcard::Result<Self::Output> {
    Ok(self.0.finalize())
  }
}

#[cfg(feature = "ledger")]
#[inline]
pub(crate) fn blake3_hash_postcard<T: serde::Serialize + ?Sized>(value: &T) -> Result<Blake3Hash, postcard::Error> {
  postcard::serialize_with_flavor(value, StackPostcardHashFlavor(StackBlake3Hasher::new()))
}
