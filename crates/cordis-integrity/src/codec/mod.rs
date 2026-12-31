//! Shared `postcard` binary serialization, bounded varint cursor/encoder, and strict ASCII hex helpers.

mod depth;
mod varint;

use alloc::{string::String, vec, vec::Vec};
use core::fmt;
use serde::Serialize;
use serde::de::{Deserialize, DeserializeOwned};

#[cfg(all(feature = "ledger", feature = "pqc"))]
pub(crate) use self::depth::decode_postcard_canonical_seed_prefix;
#[cfg(any(feature = "ledger", feature = "pqc"))]
pub(crate) use self::depth::decode_postcard_canonical_seed_with_limits;
pub use self::depth::{DepthGuard, DepthState, DepthWrap, WrapState};
pub use self::varint::{VarintError, WireCursor, WireCursorError, postcard_varint_len, read_varint_u64, varint_u64_len, write_len_prefixed_bytes, write_varint_u64};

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

struct BoundedVecFlavor<'a> {
  buf: &'a mut Vec<u8>,
  limit: usize,
  overflow_size: &'a mut Option<usize>,
}

impl postcard::ser_flavors::Flavor for BoundedVecFlavor<'_> {
  type Output = ();
  #[inline(always)]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(1);
    if next_len > self.limit {
      *self.overflow_size = Some(next_len);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.push(data);
    Ok(())
  }
  #[inline(always)]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    let next_len = self.buf.len().saturating_add(data.len());
    if next_len > self.limit {
      *self.overflow_size = Some(next_len);
      return Err(postcard::Error::SerializeBufferFull);
    }
    self.buf.extend_from_slice(data);
    Ok(())
  }
  #[inline(always)]
  fn finalize(self) -> Result<(), postcard::Error> {
    Ok(())
  }
}

pub fn encode_postcard_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), PostcardDecodeError> {
  buf.clear();
  let mut overflow = None;
  let res = postcard::serialize_with_flavor(value, BoundedVecFlavor { buf, limit: max_bytes, overflow_size: &mut overflow }).map_err(|err| map_bounded_ser_err(err, overflow, max_bytes));
  if res.is_err() {
    buf.clear();
  }
  res
}

#[cfg(all(feature = "ledger", not(target_arch = "wasm32")))]
pub(crate) fn encode_postcard_append_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_payload: usize) -> Result<(), PostcardDecodeError> {
  let base_len = buf.len();
  let limit = base_len.saturating_add(max_payload);
  let mut overflow = None;
  let res = postcard::serialize_with_flavor(value, BoundedVecFlavor { buf, limit, overflow_size: &mut overflow })
    .map_err(|err| map_bounded_ser_err(err, overflow.map(|n| n.saturating_sub(base_len)), max_payload));
  if res.is_err() {
    buf.truncate(base_len);
  }
  res
}

/// Encodes `value` directly after a 4-byte big-endian payload length prefix in `buf`,
/// writing the frame in a single pass with zero buffer shifting.
#[inline]
pub fn encode_postcard_framed_into_bounded<T: Serialize + ?Sized>(value: &T, buf: &mut Vec<u8>, max_bytes: usize) -> Result<(), PostcardDecodeError> {
  buf.clear();
  if max_bytes < 4 {
    return Err(PostcardDecodeError::PayloadTooLarge { actual: 4, max: max_bytes });
  }
  let max_frame = max_bytes.min((u32::MAX as usize).saturating_add(4));
  buf.extend_from_slice(&[0u8; 4]);
  let mut overflow = None;
  let res = postcard::serialize_with_flavor(value, BoundedVecFlavor { buf, limit: max_frame, overflow_size: &mut overflow }).map_err(|err| map_bounded_ser_err(err, overflow, max_frame));
  if res.is_err() {
    buf.clear();
    return res;
  }
  let payload_len = buf.len() - 4;
  let Ok(frame_len) = u32::try_from(payload_len) else {
    buf.clear();
    return Err(PostcardDecodeError::PayloadTooLarge { actual: buf.len(), max: max_frame });
  };
  buf[..4].copy_from_slice(&frame_len.to_be_bytes());
  Ok(())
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
  let mut buf = StackOrVecBuf::<128>::new();
  let mut overflow = None;
  postcard::serialize_with_flavor(value, StackOrVecFlavor::new(&mut buf, max_bytes, &mut overflow)).map_err(|err| map_bounded_ser_err(err, overflow, max_bytes))?;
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

fn write_hex_lower(bytes: &[u8], out: &mut [u8]) {
  out.as_chunks_mut::<2>().0.iter_mut().zip(bytes).for_each(|(dst, &b)| *dst = [HEX_LOWER[(b >> 4) as usize], HEX_LOWER[(b & 0x0f) as usize]]);
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
  let mut out = vec![0u8; bytes.len().saturating_mul(2)];
  write_hex_lower(bytes, &mut out);
  String::from_utf8(out).unwrap_or_default()
}

/// Encodes a fixed-size byte array into a stack-allocated lowercase ASCII hex byte array (`M == N * 2`).
#[inline]
pub const fn encode_hex_lower_stack<const N: usize, const M: usize>(bytes: &[u8; N]) -> [u8; M] {
  const { assert!(M == N * 2) };
  let mut out = [0u8; M];
  let mut i = 0;
  while i < N {
    let b = bytes[i];
    out[i * 2] = HEX_LOWER[(b >> 4) as usize];
    out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    i += 1;
  }
  out
}

fn decode_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), String> {
  out.iter_mut().zip(bytes.as_chunks::<2>().0).enumerate().try_for_each(|(i, (dst, &[hi_b, lo_b]))| {
    let nib = |b, off| hex_nibble(b).ok_or_else(|| alloc::format!("invalid hex byte at offset {off}"));
    *dst = (nib(hi_b, i * 2)? << 4) | nib(lo_b, i * 2 + 1)?;
    Ok(())
  })
}

#[cfg(any(feature = "c2sp", feature = "attestation"))]
pub(crate) fn is_lowercase_hex(hex: &str) -> bool {
  hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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

/// Parses a W3C Trace Context Level 1 `traceparent` header into `(trace_id, span_id, trace_flags)`.
///
/// Trims leading/trailing ASCII spaces and tabs, enforces lowercase hex and `-` delimiters,
/// requires exact 55-byte length for version `00`, allows optional `-<ext>` suffix for future
/// versions `01..=fe`, rejects version `ff`, and rejects all-zero `trace_id` or `span_id`.
pub fn parse_traceparent(header: &str) -> Option<([u8; 16], [u8; 8], u8)> {
  let trimmed = header.trim_matches([' ', '\t']);
  let bytes = trimmed.as_bytes();
  if bytes.len() < 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' || bytes[..55].iter().any(|b| !b.is_ascii() || b.is_ascii_uppercase()) {
    return None;
  }
  let [version] = decode_hex_array::<1>(&trimmed[..2]).ok()?;
  if version == 0xff {
    return None;
  }
  if version == 0x00 {
    if bytes.len() != 55 {
      return None;
    }
  } else if bytes.len() != 55 && (bytes.len() <= 56 || bytes[55] != b'-') {
    return None;
  }
  let trace_id = decode_hex_array::<16>(&trimmed[3..35]).ok()?;
  let span_id = decode_hex_array::<8>(&trimmed[36..52]).ok()?;
  let [trace_flags] = decode_hex_array::<1>(&trimmed[53..55]).ok()?;
  if u128::from_ne_bytes(trace_id) == 0 || u64::from_ne_bytes(span_id) == 0 {
    return None;
  }
  Some((trace_id, span_id, trace_flags))
}

/// Formats `(trace_id, span_id, trace_flags)` as a W3C Trace Context version `00` `traceparent` header.
///
/// Returns `None` if `trace_id` or `span_id` is all zeros.
pub fn format_traceparent(trace_id: &[u8; 16], span_id: &[u8; 8], trace_flags: u8) -> Option<String> {
  if u128::from_ne_bytes(*trace_id) == 0 || u64::from_ne_bytes(*span_id) == 0 {
    return None;
  }
  let mut out = [0u8; 55];
  out[0] = b'0';
  out[1] = b'0';
  out[2] = b'-';
  write_hex_lower(trace_id, &mut out[3..35]);
  out[35] = b'-';
  write_hex_lower(span_id, &mut out[36..52]);
  out[52] = b'-';
  write_hex_lower(&[trace_flags], &mut out[53..55]);
  String::from_utf8(out.to_vec()).ok()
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
