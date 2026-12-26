//! Shared `postcard` binary serialization and strict ASCII hex helpers.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::fmt;
use serde::Serialize;
use serde::de::{self, Deserialize, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

pub const DEFAULT_MAX_POSTCARD_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_PAIR_LUT: [[u8; 2]; 256] = {
  let mut t = [[0u8; 2]; 256];
  let mut i = 0usize;
  while i < 256 {
    t[i] = [HEX_LOWER[i >> 4], HEX_LOWER[i & 0x0f]];
    i += 1;
  }
  t
};
const HEX_LUT: [u8; 256] = {
  let mut t = [0xFFu8; 256];
  let mut i = 0u8;
  while i < 16 {
    t[HEX_LOWER[i as usize] as usize] = i;
    if i >= 10 {
      t[(b'A' + i - 10) as usize] = i;
    }
    i += 1;
  }
  t
};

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

impl PostcardDecodeError {
  #[inline]
  pub(crate) fn into_postcard_decode_error(self) -> postcard::Error {
    match self {
      Self::Postcard(err) => err,
      _ => postcard::Error::DeserializeBadEncoding,
    }
  }

  #[inline]
  pub(crate) fn into_postcard_encode_error(self) -> postcard::Error {
    match self {
      Self::Postcard(err) => err,
      Self::PayloadTooLarge { .. } => postcard::Error::SerializeBufferFull,
      _ => postcard::Error::SerdeSerCustom,
    }
  }
}

#[inline]
pub fn hex_nibble(b: u8) -> Option<u8> {
  let v = HEX_LUT[b as usize];
  (v != 0xFF).then_some(v)
}
struct BoundedMutVec<'a> {
  buf: &'a mut Vec<u8>,
  limit: usize,
  overflow_size: &'a mut Option<usize>,
}

impl postcard::ser_flavors::Flavor for BoundedMutVec<'_> {
  type Output = ();

  #[inline]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(1);
    if next_len > self.limit {
      *self.overflow_size = Some(next_len);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.push(data);
    Ok(())
  }

  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(data.len());
    if next_len > self.limit {
      *self.overflow_size = Some(next_len);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.extend_from_slice(data);
    Ok(())
  }

  #[inline]
  fn finalize(self) -> Result<Self::Output, postcard::Error> {
    Ok(())
  }
}

#[inline]
pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, postcard::Error> {
  postcard::to_allocvec(value)
}

/// Encodes `value` into a caller-supplied `buf` using `postcard`, enforcing `max_bytes`.
/// Clears `buf` before encoding and on error.
#[inline]
pub fn encode_postcard_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), PostcardDecodeError> {
  buf.clear();
  let mut overflow_size = None;
  let flavor = BoundedMutVec { buf, limit: max_bytes, overflow_size: &mut overflow_size };
  match postcard::serialize_with_flavor(value, flavor) {
    Ok(()) => Ok(()),
    Err(postcard::Error::SerializeBufferFull) => {
      buf.clear();
      if let Some(actual) = overflow_size { Err(PostcardDecodeError::PayloadTooLarge { actual, max: max_bytes }) } else { Err(PostcardDecodeError::Postcard(postcard::Error::SerializeBufferFull)) }
    }
    Err(err) => {
      buf.clear();
      Err(PostcardDecodeError::Postcard(err))
    }
  }
}

#[inline]
pub fn encode_postcard_bounded<T: Serialize + ?Sized>(value: &T, max_bytes: usize) -> Result<Vec<u8>, PostcardDecodeError> {
  let mut buf = Vec::with_capacity(256usize.min(max_bytes));
  encode_postcard_into_bounded(value, &mut buf, max_bytes)?;
  Ok(buf)
}

const STACK_ENCODE_CAP: usize = 128;

enum StackOrVecBuf {
  Stack { buf: [u8; STACK_ENCODE_CAP], len: usize },
  Heap(Vec<u8>),
}

impl StackOrVecBuf {
  #[inline]
  const fn new() -> Self {
    Self::Stack { buf: [0u8; STACK_ENCODE_CAP], len: 0 }
  }

  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Stack { len, .. } => *len,
      Self::Heap(v) => v.len(),
    }
  }

  #[inline]
  fn as_slice(&self) -> &[u8] {
    match self {
      Self::Stack { buf, len } => &buf[..*len],
      Self::Heap(v) => v.as_slice(),
    }
  }

  #[cold]
  fn spill(&mut self, needed: usize) -> &mut Vec<u8> {
    if let Self::Stack { buf, len } = self {
      let mut v = Vec::with_capacity(needed.max(STACK_ENCODE_CAP * 2));
      v.extend_from_slice(&buf[..*len]);
      *self = Self::Heap(v);
    }
    match self {
      Self::Heap(v) => v,
      Self::Stack { .. } => unreachable!(),
    }
  }
}

struct StackOrVecFlavor<'a> {
  buf: &'a mut StackOrVecBuf,
  limit: usize,
  overflow_size: &'a mut Option<usize>,
}

impl postcard::ser_flavors::Flavor for StackOrVecFlavor<'_> {
  type Output = ();

  #[inline]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(1);
    if next_len > self.limit {
      *self.overflow_size = Some(next_len);
      return Err(postcard::Error::SerializeBufferFull);
    }
    match self.buf {
      StackOrVecBuf::Stack { buf, len } if *len < STACK_ENCODE_CAP => {
        buf[*len] = data;
        *len += 1;
      }
      StackOrVecBuf::Stack { .. } => {
        self.buf.spill(next_len).push(data);
      }
      StackOrVecBuf::Heap(v) => v.push(data),
    }
    Ok(())
  }

  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(data.len());
    if next_len > self.limit {
      *self.overflow_size = Some(next_len);
      return Err(postcard::Error::SerializeBufferFull);
    }
    match self.buf {
      StackOrVecBuf::Stack { buf, len } if data.len() <= STACK_ENCODE_CAP - *len => {
        let end = *len + data.len();
        buf[*len..end].copy_from_slice(data);
        *len = end;
      }
      StackOrVecBuf::Stack { .. } => {
        self.buf.spill(next_len).extend_from_slice(data);
      }
      StackOrVecBuf::Heap(v) => v.extend_from_slice(data),
    }
    Ok(())
  }

  #[inline]
  fn finalize(self) -> Result<Self::Output, postcard::Error> {
    Ok(())
  }
}

/// Encodes `value` into a temporary stack buffer (spilling to heap if > 128 bytes)
/// bounded by `max_bytes`, then invokes `f` with the encoded byte slice.
#[inline]
pub fn with_encoded_postcard_bounded<T: Serialize + ?Sized, R>(value: &T, max_bytes: usize, f: impl FnOnce(&[u8]) -> R) -> Result<R, PostcardDecodeError> {
  let mut buf = StackOrVecBuf::new();
  let mut overflow_size = None;
  let flavor = StackOrVecFlavor { buf: &mut buf, limit: max_bytes, overflow_size: &mut overflow_size };
  match postcard::serialize_with_flavor(value, flavor) {
    Ok(()) => Ok(f(buf.as_slice())),
    Err(postcard::Error::SerializeBufferFull) => {
      if let Some(actual) = overflow_size {
        Err(PostcardDecodeError::PayloadTooLarge { actual, max: max_bytes })
      } else {
        Err(PostcardDecodeError::Postcard(postcard::Error::SerializeBufferFull))
      }
    }
    Err(err) => Err(PostcardDecodeError::Postcard(err)),
  }
}

#[inline]
pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
  decode_postcard_bounded(bytes).map_err(PostcardDecodeError::into_postcard_decode_error)
}

#[inline]
pub fn decode_postcard_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PostcardDecodeError> {
  decode_postcard_with_limits(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)
}

/// Decodes a `postcard` prefix with bounded nesting depth, returning `(value, remaining_bytes)`.
pub fn decode_postcard_prefix_with_limits<'de, T: Deserialize<'de>>(bytes: &'de [u8], max_depth: usize) -> Result<(T, &'de [u8]), PostcardDecodeError> {
  let mut inner = postcard::Deserializer::from_bytes(bytes);
  let st = DepthState::new(max_depth);
  let val = T::deserialize(DepthWrap::new(&mut inner, &st)).map_err(|e| if st.exceeded() { PostcardDecodeError::DepthExceeded { max: max_depth } } else { e.into() })?;
  let rem = inner.finalize()?;
  Ok((val, rem))
}

/// Decodes a borrowed `postcard` payload enforcing `max_bytes`, `max_depth`, and zero trailing bytes.
pub fn decode_postcard_borrowed_with_limits<'de, T: Deserialize<'de>>(bytes: &'de [u8], max_bytes: usize, max_depth: usize) -> Result<T, PostcardDecodeError> {
  if bytes.len() > max_bytes {
    return Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: max_bytes });
  }
  let (val, rem) = decode_postcard_prefix_with_limits(bytes, max_depth)?;
  if !rem.is_empty() {
    return Err(PostcardDecodeError::TrailingBytes { count: rem.len() });
  }
  Ok(val)
}

#[inline]
pub fn decode_postcard_with_limits<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, PostcardDecodeError> {
  decode_postcard_borrowed_with_limits(bytes, max_bytes, max_depth)
}

/// Shared nesting-depth budget tracked across a [`DepthWrap`] deserialization tree.
pub struct DepthState(Cell<usize>, Cell<bool>);

struct DepthGuard<'a>(&'a DepthState);

/// Zero-overhead Serde adapter that enforces a [`DepthState`] nesting budget on any `Deserializer`.
pub struct DepthWrap<'a, T>(T, &'a DepthState);

impl Drop for DepthGuard<'_> {
  #[inline]
  fn drop(&mut self) {
    self.0.0.set(self.0.0.get() + 1);
  }
}

impl DepthState {
  /// Creates a new [`DepthState`] allowing up to `max_depth` nested containers.
  #[inline]
  pub const fn new(max_depth: usize) -> Self {
    Self(Cell::new(max_depth), Cell::new(false))
  }

  /// Returns `true` if deserialization tripped the nesting depth limit.
  #[inline]
  pub fn exceeded(&self) -> bool {
    self.1.get()
  }

  /// Returns the remaining nesting depth budget.
  #[inline]
  pub fn remaining(&self) -> usize {
    self.0.get()
  }

  #[inline]
  fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
    let rem = self.0.get();
    if rem == 0 {
      self.1.set(true);
      return Err(de::Error::custom("postcard nesting depth exceeded"));
    }
    self.0.set(rem - 1);
    Ok(DepthGuard(self))
  }
}

impl<'a, T> DepthWrap<'a, T> {
  /// Wraps a Serde `Deserializer` (or seed/visitor) with the given [`DepthState`].
  #[inline]
  pub const fn new(inner: T, state: &'a DepthState) -> Self {
    Self(inner, state)
  }

  /// Unwraps the inner value.
  #[inline]
  pub fn into_inner(self) -> T {
    self.0
  }
}

macro_rules! impl_depth_wrap {
  (dl: $($m:ident($($a:ident: $t:ty),*)),*; dn: $($nm:ident($($na:ident: $nt:ty),*)),*; vv: $($vm:ident($($va:ident: $vt:ty)?)),*; vw: $($wm:ident<$wb:ident>),*) => {
    impl<'a, 'de, D: Deserializer<'de>> Deserializer<'de> for DepthWrap<'a, D> {
      type Error = D::Error;
      #[inline]
      fn is_human_readable(&self) -> bool { self.0.is_human_readable() }
      $(#[inline] fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { self.0.$m($($a,)* v) })*
      $(#[inline] fn $nm<V: Visitor<'de>>(self, $($na: $nt,)* v: V) -> Result<V::Value, Self::Error> { let _g = self.1.enter::<Self::Error>()?; self.0.$nm($($na,)* DepthWrap(v, self.1)) })*
    }
    impl<'a, 'de, V: Visitor<'de>> Visitor<'de> for DepthWrap<'a, V> {
      type Value = V::Value;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) }
      $(#[inline] fn $vm<E: de::Error>(self $(, $va: $vt)?) -> Result<Self::Value, E> { self.0.$vm($($va)?) })*
      $(#[inline] fn $wm<T: $wb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { self.0.$wm(DepthWrap(x, self.1)) })*
    }
    impl<'a, 'de, A: SeqAccess<'de>> SeqAccess<'de> for DepthWrap<'a, A> {
      type Error = A::Error;
      #[inline]
      fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Self::Error> { self.0.next_element_seed(DepthWrap(s, self.1)) }
      #[inline]
      fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
    }
    impl<'a, 'de, A: MapAccess<'de>> MapAccess<'de> for DepthWrap<'a, A> {
      type Error = A::Error;
      #[inline]
      fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, s: K) -> Result<Option<K::Value>, Self::Error> { self.0.next_key_seed(DepthWrap(s, self.1)) }
      #[inline]
      fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, s: V) -> Result<V::Value, Self::Error> { self.0.next_value_seed(DepthWrap(s, self.1)) }
      #[inline]
      fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
        self.0.next_entry_seed(DepthWrap(k, self.1), DepthWrap(v, self.1))
      }
      #[inline]
      fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
    }
    impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for DepthWrap<'a, A> {
      type Error = A::Error;
      type Variant = DepthWrap<'a, A::Variant>;
      #[inline]
      fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> {
        let (v, r) = self.0.variant_seed(DepthWrap(s, self.1))?;
        Ok((v, DepthWrap(r, self.1)))
      }
    }
    impl<'a, 'de, A: VariantAccess<'de>> VariantAccess<'de> for DepthWrap<'a, A> {
      type Error = A::Error;
      #[inline]
      fn unit_variant(self) -> Result<(), Self::Error> { self.0.unit_variant() }
      #[inline]
      fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, s: T) -> Result<T::Value, Self::Error> { self.0.newtype_variant_seed(DepthWrap(s, self.1)) }
      #[inline]
      fn tuple_variant<V: Visitor<'de>>(self, l: usize, v: V) -> Result<V::Value, Self::Error> { self.0.tuple_variant(l, DepthWrap(v, self.1)) }
      #[inline]
      fn struct_variant<V: Visitor<'de>>(self, f: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> { self.0.struct_variant(f, DepthWrap(v, self.1)) }
    }
    impl<'a, 'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for DepthWrap<'a, T> {
      type Value = T::Value;
      #[inline]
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
  if bytes.len() <= 64 {
    let mut buf = [0u8; 128];
    for (&b, dst) in bytes.iter().zip(buf.as_chunks_mut::<2>().0) {
      *dst = HEX_PAIR_LUT[b as usize];
    }
    return core::str::from_utf8(&buf[..bytes.len() * 2]).map(String::from).unwrap_or_default();
  }
  let mut out = Vec::with_capacity(bytes.len().saturating_mul(2));
  for &b in bytes {
    out.extend_from_slice(&HEX_PAIR_LUT[b as usize]);
  }
  String::from_utf8(out).unwrap_or_default()
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
struct SizeCountFlavor(usize);

#[cfg(any(feature = "ledger", feature = "pqc"))]
impl postcard::ser_flavors::Flavor for SizeCountFlavor {
  type Output = usize;

  #[inline]
  fn try_push(&mut self, _data: u8) -> Result<(), postcard::Error> {
    self.0 = self.0.saturating_add(1);
    Ok(())
  }

  #[inline]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    self.0 = self.0.saturating_add(data.len());
    Ok(())
  }

  #[inline]
  fn finalize(self) -> Result<Self::Output, postcard::Error> {
    Ok(self.0)
  }
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
#[inline]
pub(crate) fn encoded_postcard_len<T: Serialize + ?Sized>(value: &T) -> Result<usize, postcard::Error> {
  postcard::serialize_with_flavor(value, SizeCountFlavor(0))
}

/// Error returned when decoding a canonical unsigned LEB128 varint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarintError {
  Eof,
  Overflow,
  NonCanonical,
}
impl_display_error!(VarintError, |s, f| match s {
  Self::Eof => f.write_str("unexpected end of input while decoding varint"),
  Self::Overflow => f.write_str("varint overflow"),
  Self::NonCanonical => f.write_str("non-canonical varint encoding"),
});

/// Decodes a canonical unsigned LEB128 `u64` varint, rejecting overlong encodings and overflow.
#[inline]
pub fn read_varint_u64(bytes: &[u8]) -> Result<(u64, &[u8]), VarintError> {
  let (&first, rest) = bytes.split_first().ok_or(VarintError::Eof)?;
  if first < 0x80 {
    return Ok((first as u64, rest));
  }
  let mut val = (first & 0x7F) as u64;
  let mut shift = 7u32;
  for (i, &b) in rest.iter().enumerate() {
    if i == 8 {
      if b > 1 {
        return Err(VarintError::Overflow);
      }
      if b == 0 {
        return Err(VarintError::NonCanonical);
      }
      val |= (b as u64) << 63;
      return Ok((val, &rest[9..]));
    }
    if b < 0x80 {
      if b == 0 {
        return Err(VarintError::NonCanonical);
      }
      val |= (b as u64) << shift;
      return Ok((val, &rest[i + 1..]));
    }
    val |= ((b & 0x7F) as u64) << shift;
    shift += 7;
  }
  Err(VarintError::Eof)
}

/// Appends a canonical unsigned LEB128 `u64` varint to `out`.
#[inline]
pub fn write_varint_u64(out: &mut Vec<u8>, mut value: u64) {
  if value < 0x80 {
    out.push(value as u8);
    return;
  }
  let mut buf = [0u8; 10];
  let mut i = 0usize;
  while value >= 0x80 {
    buf[i] = (value as u8) | 0x80;
    value >>= 7;
    i += 1;
  }
  buf[i] = value as u8;
  out.extend_from_slice(&buf[..=i]);
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) struct WireReader<'a, 'b> {
  rem: &'a [u8],
  label: &'b str,
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
impl<'a, 'b> WireReader<'a, 'b> {
  #[inline]
  pub(crate) const fn new(bytes: &'a [u8], label: &'b str) -> Self {
    Self { rem: bytes, label }
  }

  #[inline]
  pub(crate) const fn remaining(&self) -> &'a [u8] {
    self.rem
  }

  #[cfg(feature = "pqc")]
  #[inline]
  pub(crate) fn set_remaining(&mut self, rem: &'a [u8]) {
    self.rem = rem;
  }

  #[inline]
  fn eof(&self) -> crate::error::IntegrityError {
    crate::error::IntegrityError::Serialization(alloc::format!("failed to decode {}: unexpected end of input", self.label))
  }

  #[inline]
  fn map_varint_err(&self, err: VarintError) -> crate::error::IntegrityError {
    match err {
      VarintError::NonCanonical => crate::error::IntegrityError::Serialization(alloc::format!("failed to decode {}: non-canonical varint encoding", self.label)),
      VarintError::Eof => self.eof(),
      VarintError::Overflow => crate::error::IntegrityError::Serialization(alloc::format!("failed to decode {}: varint overflow", self.label)),
    }
  }

  #[inline]
  pub(crate) fn read_varint_u64(&mut self) -> Result<u64, crate::error::IntegrityError> {
    let (v, rest) = read_varint_u64(self.rem).map_err(|e| self.map_varint_err(e))?;
    self.rem = rest;
    Ok(v)
  }

  #[cfg(feature = "pqc")]
  #[inline]
  pub(crate) fn read_u16(&mut self) -> Result<u16, crate::error::IntegrityError> {
    let v = self.read_varint_u64()?;
    u16::try_from(v).map_err(|_| crate::error::IntegrityError::Serialization(alloc::format!("failed to decode {}: invalid encoding", self.label)))
  }

  #[inline]
  pub(crate) fn read_usize(&mut self) -> Result<usize, crate::error::IntegrityError> {
    let v = self.read_varint_u64()?;
    Ok(usize::try_from(v).unwrap_or(usize::MAX))
  }

  #[cfg(feature = "pqc")]
  #[inline]
  pub(crate) fn read_u8(&mut self) -> Result<u8, crate::error::IntegrityError> {
    let (&b, rest) = self.rem.split_first().ok_or_else(|| self.eof())?;
    self.rem = rest;
    Ok(b)
  }

  #[inline]
  pub(crate) fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], crate::error::IntegrityError> {
    let (head, tail) = self.rem.split_at_checked(len).ok_or_else(|| self.eof())?;
    self.rem = tail;
    Ok(head)
  }

  #[inline]
  pub(crate) fn read_hash(&mut self) -> Result<crate::hash::Blake3Hash, crate::error::IntegrityError> {
    let head = self.read_bytes(32)?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(head);
    Ok(crate::hash::Blake3Hash::from_bytes(arr))
  }

  #[cfg(feature = "pqc")]
  #[inline]
  pub(crate) fn read_fixed_prefixed(&mut self, expected: usize) -> Result<&'a [u8], crate::error::IntegrityError> {
    let len = self.read_varint_u64()?;
    if len != expected as u64 {
      return Err(crate::error::IntegrityError::Serialization(alloc::format!("failed to decode {}: invalid encoding", self.label)));
    }
    self.read_bytes(expected)
  }

  #[inline]
  pub(crate) fn finish(self) -> Result<(), crate::error::IntegrityError> {
    if !self.rem.is_empty() {
      return Err(crate::error::IntegrityError::Serialization(alloc::format!("failed to decode {} (unexpected {} trailing byte(s))", self.label, self.rem.len())));
    }
    Ok(())
  }
}

fn decode_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), String> {
  let mut err = 0u8;
  for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
    let hi = HEX_LUT[hi_b as usize];
    let lo = HEX_LUT[lo_b as usize];
    err |= hi | lo;
    *dst = (hi << 4) | lo;
  }
  if err >= 0x80 {
    for (i, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
      if HEX_LUT[hi_b as usize] == 0xFF {
        return Err(alloc::format!("invalid hex byte at offset {}", i * 2));
      }
      if HEX_LUT[lo_b as usize] == 0xFF {
        return Err(alloc::format!("invalid hex byte at offset {}", i * 2 + 1));
      }
    }
  }
  Ok(())
}

pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], String> {
  let b = hex.as_bytes();
  if b.len() != N * 2 {
    return Err(alloc::format!("expected {} hex chars, got {}", N * 2, b.len()));
  }
  let mut out = [0u8; N];
  decode_hex_into(b, &mut out)?;
  Ok(out)
}
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
  let b = hex.as_bytes();
  if !b.len().is_multiple_of(2) {
    return Err(alloc::format!("expected even number of hex chars, got {}", b.len()));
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
