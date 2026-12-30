//! Canonical LEB128 varint encoding/decoding and bounded wire cursor.

use alloc::vec::Vec;
use core::fmt;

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
    let false = i == 8 else {
      return if b == 1 { Ok((val | (1u64 << 63), &rest[9..])) } else { Err(if b == 0 { VarintError::NonCanonical } else { VarintError::Overflow }) };
    };
    let false = b < 0x80 else {
      return if b == 0 { Err(VarintError::NonCanonical) } else { Ok((val | ((b as u64) << shift), &rest[i + 1..])) };
    };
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
