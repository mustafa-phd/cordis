//! Shared `postcard` binary serialization, bounded varint cursor/encoder, and strict ASCII hex helpers.

use alloc::{string::String, vec, vec::Vec};
use core::{cell::Cell, fmt};
use serde::Serialize;
use serde::de::{self, Deserialize, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

pub const DEFAULT_MAX_POSTCARD_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;
pub const HEX_NIBBLE_LUT: [u8; 256] = {
  let (mut t, mut i) = ([0xFFu8; 256], 0usize);
  while i < 16 {
    if i < 10 {
      t[b'0' as usize + i] = i as u8
    } else {
      (t[b'a' as usize + i - 10], t[b'A' as usize + i - 10]) = (i as u8, i as u8)
    }
    i += 1;
  }
  t
};
pub const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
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
  pub(crate) fn into_postcard_decode_error(self) -> postcard::Error {
    if let Self::Postcard(err) = self { err } else { postcard::Error::DeserializeBadEncoding }
  }
  pub(crate) fn into_postcard_encode_error(self) -> postcard::Error {
    match self {
      Self::Postcard(err) => err,
      Self::PayloadTooLarge { .. } => postcard::Error::SerializeBufferFull,
      _ => postcard::Error::SerdeSerCustom,
    }
  }
}
#[inline]
pub const fn hex_nibble(b: u8) -> Option<u8> {
  let v = HEX_NIBBLE_LUT[b as usize];
  if v < 16 { Some(v) } else { None }
}
fn map_bounded_ser_err(err: postcard::Error, overflow_size: Option<usize>, max_bytes: usize) -> PostcardDecodeError {
  if let (postcard::Error::SerializeBufferFull, Some(actual)) = (&err, overflow_size) { PostcardDecodeError::PayloadTooLarge { actual, max: max_bytes } } else { PostcardDecodeError::Postcard(err) }
}
pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, postcard::Error> {
  postcard::to_allocvec(value)
}
pub fn encode_postcard_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), PostcardDecodeError> {
  buf.clear();
  let (mut tmp, mut overflow) = (StackOrVecBuf::<0>::Heap(core::mem::take(buf)), None);
  let res = postcard::serialize_with_flavor(value, StackOrVecFlavor::new(&mut tmp, max_bytes, &mut overflow)).map_err(|err| map_bounded_ser_err(err, overflow, max_bytes));
  *buf = tmp.into_vec();
  res.is_err().then(|| buf.clear());
  res
}
pub fn encode_postcard_bounded<T: Serialize + ?Sized>(value: &T, max_bytes: usize) -> Result<Vec<u8>, PostcardDecodeError> {
  let mut buf = Vec::with_capacity(256usize.min(max_bytes));
  encode_postcard_into_bounded(value, &mut buf, max_bytes)?;
  Ok(buf)
}
pub enum StackOrVecBuf<const N: usize = 128> {
  Stack { buf: [u8; N], len: usize },
  Heap(Vec<u8>),
}
impl<const N: usize> Default for StackOrVecBuf<N> {
  fn default() -> Self {
    Self::new()
  }
}
impl<const N: usize> StackOrVecBuf<N> {
  pub const fn new() -> Self {
    Self::Stack { buf: [0u8; N], len: 0 }
  }
  pub fn len(&self) -> usize {
    self.as_slice().len()
  }
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  pub fn is_spilled(&self) -> bool {
    matches!(self, Self::Heap(_))
  }
  pub fn as_slice(&self) -> &[u8] {
    match self {
      Self::Stack { buf, len } => &buf[..*len],
      Self::Heap(v) => v.as_slice(),
    }
  }
  pub fn into_vec(self) -> Vec<u8> {
    match self {
      Self::Heap(v) => v,
      Self::Stack { buf, len } => buf[..len].to_vec(),
    }
  }
}
pub struct StackOrVecFlavor<'a, const N: usize = 128> {
  buf: &'a mut StackOrVecBuf<N>,
  limit: usize,
  overflow_size: &'a mut Option<usize>,
}
impl<'a, const N: usize> StackOrVecFlavor<'a, N> {
  pub fn new(buf: &'a mut StackOrVecBuf<N>, limit: usize, overflow_size: &'a mut Option<usize>) -> Self {
    Self { buf, limit, overflow_size }
  }
}
impl<const N: usize> postcard::ser_flavors::Flavor for StackOrVecFlavor<'_, N> {
  type Output = ();
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    self.try_extend(&[data])
  }
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(data.len());
    (next_len <= self.limit).then_some(()).ok_or_else(|| (*self.overflow_size = Some(next_len), postcard::Error::SerializeBufferFull).1)?;
    match self.buf {
      StackOrVecBuf::Stack { buf, len } if data.len() <= N - *len => {
        buf[*len..*len + data.len()].copy_from_slice(data);
        *len += data.len();
      }
      StackOrVecBuf::Stack { buf, len } => {
        let mut v = Vec::with_capacity(next_len.max(N.saturating_mul(2).max(16)));
        v.extend_from_slice(&buf[..*len]);
        v.extend_from_slice(data);
        *self.buf = StackOrVecBuf::Heap(v);
      }
      StackOrVecBuf::Heap(v) => v.extend_from_slice(data),
    }
    Ok(())
  }
  fn finalize(self) -> Result<(), postcard::Error> {
    Ok(())
  }
}
pub fn with_encoded_postcard_bounded<T: Serialize + ?Sized, R>(value: &T, max_bytes: usize, f: impl FnOnce(&[u8]) -> R) -> Result<R, PostcardDecodeError> {
  let (mut buf, mut overflow_size) = (StackOrVecBuf::<128>::new(), None);
  postcard::serialize_with_flavor(value, StackOrVecFlavor::new(&mut buf, max_bytes, &mut overflow_size)).map_err(|err| map_bounded_ser_err(err, overflow_size, max_bytes))?;
  Ok(f(buf.as_slice()))
}
pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
  decode_postcard_bounded(bytes).map_err(PostcardDecodeError::into_postcard_decode_error)
}
pub fn decode_postcard_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PostcardDecodeError> {
  decode_postcard_with_limits(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)
}
pub fn decode_postcard_prefix_with_limits<'de, T: Deserialize<'de>>(bytes: &'de [u8], max_depth: usize) -> Result<(T, &'de [u8]), PostcardDecodeError> {
  let (mut inner, st) = (postcard::Deserializer::from_bytes(bytes), DepthState::new(max_depth));
  let val = T::deserialize(DepthWrap::new(&mut inner, &st)).map_err(|e| if st.exceeded() { PostcardDecodeError::DepthExceeded { max: max_depth } } else { e.into() })?;
  Ok((val, inner.finalize()?))
}
pub fn decode_postcard_borrowed_with_limits<'de, T: Deserialize<'de>>(bytes: &'de [u8], max_bytes: usize, max_depth: usize) -> Result<T, PostcardDecodeError> {
  (bytes.len() <= max_bytes).then_some(()).ok_or(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: max_bytes })?;
  let (val, rem) = decode_postcard_prefix_with_limits(bytes, max_depth)?;
  rem.is_empty().then_some(val).ok_or(PostcardDecodeError::TrailingBytes { count: rem.len() })
}
pub fn decode_postcard_with_limits<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, PostcardDecodeError> {
  decode_postcard_borrowed_with_limits(bytes, max_bytes, max_depth)
}
pub struct DepthState(Cell<usize>, Cell<bool>);
struct DepthGuard<'a>(&'a DepthState);
pub struct DepthWrap<'a, T>(T, &'a DepthState);
impl Drop for DepthGuard<'_> {
  fn drop(&mut self) {
    self.0.0.set(self.0.0.get() + 1);
  }
}
impl DepthState {
  pub const fn new(max_depth: usize) -> Self {
    Self(Cell::new(max_depth), Cell::new(false))
  }
  pub fn exceeded(&self) -> bool {
    self.1.get()
  }
  pub fn remaining(&self) -> usize {
    self.0.get()
  }
  fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
    let next = self.0.get().checked_sub(1).ok_or_else(|| (self.1.set(true), de::Error::custom("postcard nesting depth exceeded")).1)?;
    self.0.set(next);
    Ok(DepthGuard(self))
  }
}
impl<'a, T> DepthWrap<'a, T> {
  pub const fn new(inner: T, state: &'a DepthState) -> Self {
    Self(inner, state)
  }
  pub fn into_inner(self) -> T {
    self.0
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
fn write_hex_lower(bytes: &[u8], out: &mut [u8]) {
  out.as_chunks_mut::<2>().0.iter_mut().zip(bytes).for_each(|(dst, &b)| *dst = [HEX_LOWER[(b >> 4) as usize], HEX_LOWER[(b & 0x0f) as usize]]);
}
pub fn encode_hex_lower(bytes: &[u8]) -> String {
  let mut out = vec![0u8; bytes.len().saturating_mul(2)];
  write_hex_lower(bytes, &mut out);
  String::from_utf8(out).unwrap_or_default()
}
#[cfg(all(feature = "ledger", feature = "pqc"))]
pub(crate) fn encode_hex_lower_32(bytes: &[u8; 32]) -> [u8; 64] {
  let mut out = [0u8; 64];
  write_hex_lower(bytes, &mut out);
  out
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarintError {
  Eof,
  Overflow,
  NonCanonical,
}
impl_display_error!(VarintError, |s, f| f.write_str(match s {
  Self::Eof => "unexpected end of input while decoding varint",
  Self::Overflow => "varint overflow",
  Self::NonCanonical => "non-canonical varint encoding",
}));
pub const fn varint_u64_len(value: u64) -> usize {
  ((63 - (value | 1).leading_zeros()) as usize) / 7 + 1
}
pub const fn postcard_varint_len(n: usize) -> usize {
  varint_u64_len(n as u64)
}
#[inline]
pub fn read_varint_u64(bytes: &[u8]) -> Result<(u64, &[u8]), VarintError> {
  let (&first, rest) = bytes.split_first().ok_or(VarintError::Eof)?;
  let false = first < 0x80 else { return Ok((first as u64, rest)) };
  let (mut val, mut shift) = ((first & 0x7F) as u64, 7u32);
  for (i, &b) in rest.iter().enumerate() {
    let false = i == 8 else { return if b == 1 { Ok((val | (1u64 << 63), &rest[9..])) } else { Err(if b == 0 { VarintError::NonCanonical } else { VarintError::Overflow }) } };
    let false = b < 0x80 else { return if b == 0 { Err(VarintError::NonCanonical) } else { Ok((val | ((b as u64) << shift), &rest[i + 1..])) } };
    (val, shift) = (val | (((b & 0x7F) as u64) << shift), shift + 7);
  }
  Err(VarintError::Eof)
}
#[inline]
pub fn write_varint_u64(out: &mut Vec<u8>, mut value: u64) {
  let false = value < 0x80 else { return out.push(value as u8) };
  let (mut buf, mut i) = ([0u8; 10], 0usize);
  while value >= 0x80 {
    (buf[i], value, i) = ((value as u8) | 0x80, value >> 7, i + 1);
  }
  buf[i] = value as u8;
  out.extend_from_slice(&buf[..=i]);
}
pub fn write_len_prefixed_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
  write_varint_u64(out, bytes.len() as u64);
  out.extend_from_slice(bytes);
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireCursorError {
  UnexpectedEnd,
  BadVarint(VarintError),
  BadUtf8,
  LimitExceeded { actual: usize, max: usize },
}
impl_display_error!(WireCursorError, |s, f| match s {
  Self::UnexpectedEnd => f.write_str("unexpected end of input"),
  Self::BadVarint(e) => fmt::Display::fmt(e, f),
  Self::BadUtf8 => f.write_str("invalid UTF-8"),
  Self::LimitExceeded { actual, max } => write!(f, "wire length {actual} exceeds limit {max}"),
});
#[derive(Debug, Clone, Copy)]
pub struct WireCursor<'de> {
  bytes: &'de [u8],
}
impl<'de> WireCursor<'de> {
  pub const fn new(bytes: &'de [u8]) -> Self {
    Self { bytes }
  }
  pub const fn remaining(&self) -> &'de [u8] {
    self.bytes
  }
  pub const fn remaining_len(&self) -> usize {
    self.bytes.len()
  }
  pub const fn is_empty(&self) -> bool {
    self.bytes.is_empty()
  }
  pub fn set_remaining(&mut self, bytes: &'de [u8]) {
    self.bytes = bytes;
  }
  pub fn peek(&self) -> Option<u8> {
    self.bytes.first().copied()
  }
  pub fn read_u8(&mut self) -> Result<u8, WireCursorError> {
    let (&b, rest) = self.bytes.split_first().ok_or(WireCursorError::UnexpectedEnd)?;
    self.bytes = rest;
    Ok(b)
  }
  pub fn read_bytes(&mut self, len: usize) -> Result<&'de [u8], WireCursorError> {
    let (head, rest) = self.bytes.split_at_checked(len).ok_or(WireCursorError::UnexpectedEnd)?;
    self.bytes = rest;
    Ok(head)
  }
  #[inline(always)]
  pub fn read_varint_u64(&mut self) -> Result<u64, WireCursorError> {
    let (val, rest) = read_varint_u64(self.bytes).map_err(|e| if e == VarintError::Eof { WireCursorError::UnexpectedEnd } else { WireCursorError::BadVarint(e) })?;
    self.bytes = rest;
    Ok(val)
  }
  pub fn read_varint_usize(&mut self) -> Result<usize, WireCursorError> {
    usize::try_from(self.read_varint_u64()?).map_err(|_| WireCursorError::BadVarint(VarintError::Overflow))
  }
  pub fn read_len_bytes(&mut self) -> Result<&'de [u8], WireCursorError> {
    let len = self.read_varint_usize()?;
    self.read_bytes(len)
  }
  pub fn read_bounded_bytes(&mut self, max_len: usize) -> Result<&'de [u8], WireCursorError> {
    let len = self.read_varint_usize()?;
    (len <= max_len).then_some(()).ok_or(WireCursorError::LimitExceeded { actual: len, max: max_len })?;
    self.read_bytes(len)
  }
  pub fn read_str(&mut self) -> Result<&'de str, WireCursorError> {
    core::str::from_utf8(self.read_len_bytes()?).map_err(|_| WireCursorError::BadUtf8)
  }
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
mod canonical_seed {
  use super::*;
  use crate::error::{ErrorSlot, IntegrityError, check_limit, map_decode_err};

  struct TrackSlice<'de>(&'de Cell<&'de [u8]>);
  impl<'de> postcard::de_flavors::Flavor<'de> for TrackSlice<'de> {
    type Remainder = &'de [u8];
    type Source = &'de [u8];
    #[inline(always)]
    fn pop(&mut self) -> Result<u8, postcard::Error> {
      let (&b, rest) = self.0.get().split_first().ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
      self.0.set(rest);
      Ok(b)
    }
    #[inline(always)]
    fn try_take_n(&mut self, ct: usize) -> Result<&'de [u8], postcard::Error> {
      let (head, rest) = self.0.get().split_at_checked(ct).ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
      self.0.set(rest);
      Ok(head)
    }
    #[inline(always)]
    fn finalize(self) -> Result<Self::Remainder, postcard::Error> {
      Ok(self.0.get())
    }
  }
  struct CanonicalState<'de, 'a> {
    depth: DepthState,
    rem: &'de Cell<&'de [u8]>,
    varint_err: Cell<Option<VarintError>>,
    err: &'a ErrorSlot,
  }
  impl<'de> CanonicalState<'de, '_> {
    #[inline(always)]
    fn check_varint<E: de::Error>(&self) -> Result<(), E> {
      let rem = self.rem.get();
      match rem.first() {
        Some(&b) if b < 0x80 => Ok(()),
        Some(_) => match read_varint_u64(rem) {
          Ok(_) | Err(VarintError::Eof) => Ok(()),
          Err(e) => {
            self.varint_err.set(Some(e));
            Err(de::Error::custom(e))
          }
        },
        None => Ok(()),
      }
    }
    #[inline(always)]
    fn check_str_varint<E: de::Error>(&self) -> Result<(), E> {
      let rem = self.rem.get();
      let limit = self.err.take_str_limit();
      let len = match rem.first() {
        Some(&b) if b < 0x80 => b as u64,
        Some(_) => match read_varint_u64(rem) {
          Ok((v, _)) => v,
          Err(VarintError::Eof) => return Ok(()),
          Err(e) => {
            self.varint_err.set(Some(e));
            return Err(de::Error::custom(e));
          }
        },
        None => return Ok(()),
      };
      if let Some((max, kind, empty_err)) = limit {
        let len = usize::try_from(len).map_err(|_| {
          self.varint_err.set(Some(VarintError::Overflow));
          de::Error::custom(VarintError::Overflow)
        })?;
        self.err.check(crate::error::check_bounded_str(len, max, kind, empty_err))?;
      }
      Ok(())
    }
    #[inline(always)]
    fn take_n<E: de::Error>(&self, n: usize) -> Result<&'de [u8], E> {
      let (head, rest) = self.rem.get().split_at_checked(n).ok_or_else(|| de::Error::custom(postcard::Error::DeserializeUnexpectedEnd))?;
      self.rem.set(rest);
      Ok(head)
    }
  }
  struct CanonicalWrap<'de, 'a, T>(T, &'a CanonicalState<'de, 'a>);
  macro_rules! impl_canonical_wrap {
    (
      dl: $($m:ident($($a:ident: $t:ty),*)),*;
      dlv: $($vm:ident($($va:ident: $vt:ty),*)),*;
      dls: $($sm:ident()),*;
      dn: $($nm:ident($($na:ident: $nt:ty),*)),*;
      dnv: $($nvm:ident($($nva:ident: $nvt:ty),*)),*;
      vv: $($vvm:ident($($vva:ident: $vvt:ty)?)),*;
      vw: $($wm:ident<$wb:ident>),*
    ) => {
      impl<'de, 'a, D: Deserializer<'de>> Deserializer<'de> for CanonicalWrap<'de, 'a, D> {
        type Error = D::Error;
        #[inline(always)] fn is_human_readable(&self) -> bool { self.0.is_human_readable() }
        $(#[inline(always)] fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { self.0.$m($($a,)* v) })*
        $(#[inline(always)] fn $vm<V: Visitor<'de>>(self, $($va: $vt,)* v: V) -> Result<V::Value, Self::Error> { self.1.check_varint::<Self::Error>()?; self.0.$vm($($va,)* v) })*
        $(#[inline(always)] fn $sm<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> { self.1.check_str_varint::<Self::Error>()?; self.0.$sm(v) })*
        #[inline(always)]
        fn deserialize_newtype_struct<V: Visitor<'de>>(self, n: &'static str, v: V) -> Result<V::Value, Self::Error> {
          let _g = self.1.depth.enter::<Self::Error>()?;
          if n == "Blake3Hash" {
            let head = self.1.take_n::<Self::Error>(32)?;
            return v.visit_borrowed_bytes(head);
          }
          self.0.deserialize_newtype_struct(n, CanonicalWrap(v, self.1))
        }
        $(#[inline(always)] fn $nm<V: Visitor<'de>>(self, $($na: $nt,)* v: V) -> Result<V::Value, Self::Error> { let _g = self.1.depth.enter::<Self::Error>()?; self.0.$nm($($na,)* CanonicalWrap(v, self.1)) })*
        $(#[inline(always)] fn $nvm<V: Visitor<'de>>(self, $($nva: $nvt,)* v: V) -> Result<V::Value, Self::Error> { self.1.check_varint::<Self::Error>()?; let _g = self.1.depth.enter::<Self::Error>()?; self.0.$nvm($($nva,)* CanonicalWrap(v, self.1)) })*
      }
      impl<'de, 'a, V: Visitor<'de>> Visitor<'de> for CanonicalWrap<'de, 'a, V> {
        type Value = V::Value;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) }
        $(#[inline(always)] fn $vvm<E: de::Error>(self $(, $vva: $vvt)?) -> Result<Self::Value, E> { self.0.$vvm($($vva)?) })*
        $(#[inline(always)] fn $wm<T: $wb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { self.0.$wm(CanonicalWrap(x, self.1)) })*
      }
      impl<'de, 'a, A: SeqAccess<'de>> SeqAccess<'de> for CanonicalWrap<'de, 'a, A> {
        type Error = A::Error;
        #[inline(always)] fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Self::Error> { self.0.next_element_seed(CanonicalWrap(s, self.1)) }
        #[inline(always)] fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'de, 'a, A: MapAccess<'de>> MapAccess<'de> for CanonicalWrap<'de, 'a, A> {
        type Error = A::Error;
        #[inline(always)] fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, s: K) -> Result<Option<K::Value>, Self::Error> { self.0.next_key_seed(CanonicalWrap(s, self.1)) }
        #[inline(always)] fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, s: V) -> Result<V::Value, Self::Error> { self.0.next_value_seed(CanonicalWrap(s, self.1)) }
        #[inline(always)] fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> { self.0.next_entry_seed(CanonicalWrap(k, self.1), CanonicalWrap(v, self.1)) }
        #[inline(always)] fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'de, 'a, A: EnumAccess<'de>> EnumAccess<'de> for CanonicalWrap<'de, 'a, A> {
        type Error = A::Error;
        type Variant = CanonicalWrap<'de, 'a, A::Variant>;
        #[inline(always)] fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> { let (v, r) = self.0.variant_seed(CanonicalWrap(s, self.1))?; Ok((v, CanonicalWrap(r, self.1))) }
      }
      impl<'de, 'a, A: VariantAccess<'de>> VariantAccess<'de> for CanonicalWrap<'de, 'a, A> {
        type Error = A::Error;
        #[inline(always)] fn unit_variant(self) -> Result<(), Self::Error> { self.0.unit_variant() }
        #[inline(always)] fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, s: T) -> Result<T::Value, Self::Error> { self.0.newtype_variant_seed(CanonicalWrap(s, self.1)) }
        #[inline(always)] fn tuple_variant<V: Visitor<'de>>(self, l: usize, v: V) -> Result<V::Value, Self::Error> { self.0.tuple_variant(l, CanonicalWrap(v, self.1)) }
        #[inline(always)] fn struct_variant<V: Visitor<'de>>(self, f: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> { self.0.struct_variant(f, CanonicalWrap(v, self.1)) }
      }
      impl<'de, 'a, T: DeserializeSeed<'de>> DeserializeSeed<'de> for CanonicalWrap<'de, 'a, T> {
        type Value = T::Value;
        #[inline(always)] fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { self.0.deserialize(CanonicalWrap(d, self.1)) }
      }
    };
  }
  impl_canonical_wrap!(
    dl: deserialize_bool(), deserialize_i8(), deserialize_u8(), deserialize_i128(), deserialize_u128(), deserialize_f32(), deserialize_f64(), deserialize_unit(), deserialize_unit_struct(n: &'static str), deserialize_identifier();
    dlv: deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_u16(), deserialize_u32(), deserialize_u64(), deserialize_char(), deserialize_bytes(), deserialize_byte_buf();
    dls: deserialize_str(), deserialize_string();
    dn: deserialize_any(), deserialize_option(), deserialize_tuple(l: usize), deserialize_tuple_struct(n: &'static str, l: usize), deserialize_struct(n: &'static str, f: &'static [&'static str]), deserialize_ignored_any();
    dnv: deserialize_seq(), deserialize_map(), deserialize_enum(n: &'static str, v: &'static [&'static str]);
    vv: visit_bool(v: bool), visit_i8(v: i8), visit_i16(v: i16), visit_i32(v: i32), visit_i64(v: i64), visit_i128(v: i128), visit_u8(v: u8), visit_u16(v: u16), visit_u32(v: u32),
      visit_u64(v: u64), visit_u128(v: u128), visit_f32(v: f32), visit_f64(v: f64), visit_char(v: char), visit_str(v: &str), visit_borrowed_str(v: &'de str), visit_string(v: String),
      visit_bytes(v: &[u8]), visit_borrowed_bytes(v: &'de [u8]), visit_byte_buf(v: Vec<u8>), visit_none(), visit_unit();
    vw: visit_some<Deserializer>, visit_newtype_struct<Deserializer>, visit_seq<SeqAccess>, visit_map<MapAccess>, visit_enum<EnumAccess>
  );
  pub(crate) fn decode_postcard_canonical_seed_prefix<'a, T, S>(
    seed: S, bytes: &'a [u8], max_depth: usize, bytes_kind: &'static str, label: &str, err: &ErrorSlot,
  ) -> Result<(T, &'a [u8]), IntegrityError>
  where
    S: for<'de> DeserializeSeed<'de, Value = T>,
  {
    let rem = Cell::new(bytes);
    let st = CanonicalState { depth: DepthState::new(max_depth), rem: &rem, varint_err: Cell::new(None), err };
    let mut inner = postcard::Deserializer::from_flavor(TrackSlice(&rem));
    let res = seed.deserialize(CanonicalWrap(&mut inner, &st)).map_err(|e| {
      if let Some(ve) = st.varint_err.get() {
        let _: postcard::Error = err.fail(IntegrityError::Serialization(alloc::format!("failed to decode {label}: {ve}")));
      }
      if st.depth.exceeded() { PostcardDecodeError::DepthExceeded { max: max_depth } } else { e.into() }
    });
    let val = err.resolve(res, bytes_kind, label)?;
    let tail_len = err.resolve(inner.finalize().map_err(PostcardDecodeError::from), bytes_kind, label)?.len();
    Ok((val, &bytes[bytes.len() - tail_len..]))
  }
  pub(crate) fn decode_postcard_canonical_seed_with_limits<T, S>(
    seed: S, bytes: &[u8], max_bytes: usize, max_depth: usize, bytes_kind: &'static str, label: &str, err: &ErrorSlot,
  ) -> Result<T, IntegrityError>
  where
    S: for<'de> DeserializeSeed<'de, Value = T>,
  {
    check_limit(bytes.len(), max_bytes, bytes_kind)?;
    let (val, rem) = decode_postcard_canonical_seed_prefix(seed, bytes, max_depth, bytes_kind, label, err)?;
    rem.is_empty().then_some(val).ok_or_else(|| map_decode_err(PostcardDecodeError::TrailingBytes { count: rem.len() }, bytes_kind, label))
  }
}
#[cfg(all(feature = "ledger", feature = "pqc"))]
pub(crate) use canonical_seed::decode_postcard_canonical_seed_prefix;
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) use canonical_seed::decode_postcard_canonical_seed_with_limits;
fn decode_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), String> {
  out.iter_mut().zip(bytes.as_chunks::<2>().0).enumerate().try_for_each(|(i, (dst, &[hi_b, lo_b]))| {
    let nib = |b, off| hex_nibble(b).ok_or_else(|| alloc::format!("invalid hex byte at offset {off}"));
    *dst = (nib(hi_b, i * 2)? << 4) | nib(lo_b, i * 2 + 1)?;
    Ok(())
  })
}
pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], String> {
  let b = hex.as_bytes();
  (b.len() == N * 2).then_some(()).ok_or_else(|| alloc::format!("expected {} hex chars, got {}", N * 2, b.len()))?;
  let mut out = [0u8; N];
  decode_hex_into(b, &mut out)?;
  Ok(out)
}
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
  let b = hex.as_bytes();
  b.len().is_multiple_of(2).then_some(()).ok_or_else(|| alloc::format!("expected even number of hex chars, got {}", b.len()))?;
  let mut out = vec![0u8; b.len() / 2];
  decode_hex_into(b, &mut out)?;
  Ok(out)
}
pub trait PostcardCodec: Serialize + DeserializeOwned {
  fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    encode_postcard(self)
  }
  fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
    decode_postcard(bytes)
  }
  fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    decode_postcard_bounded(bytes)
  }
  fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
    decode_postcard_with_limits(bytes, max_bytes, max_depth)
  }
}
impl<T: Serialize + DeserializeOwned> PostcardCodec for T {}
