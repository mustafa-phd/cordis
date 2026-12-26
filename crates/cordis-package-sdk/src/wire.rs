//! Shared `#![no_std]` + `alloc` postcard LEB128 wire cursor and encoding helpers.

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireErr {
  UnexpectedEnd,
  BadVarint,
  BadUtf8,
}

#[derive(Clone, Copy)]
pub(crate) struct WireCursor<'de> {
  bytes: &'de [u8],
}

impl<'de> WireCursor<'de> {
  #[inline]
  pub(crate) const fn new(bytes: &'de [u8]) -> Self {
    Self { bytes }
  }

  #[inline]
  pub(crate) const fn remaining(&self) -> usize {
    self.bytes.len()
  }

  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.bytes.is_empty()
  }

  #[inline]
  pub(crate) fn peek(&self) -> Option<u8> {
    self.bytes.first().copied()
  }

  #[inline]
  pub(crate) fn read_byte(&mut self) -> Result<u8, WireErr> {
    let (&b, rest) = self.bytes.split_first().ok_or(WireErr::UnexpectedEnd)?;
    self.bytes = rest;
    Ok(b)
  }

  #[inline]
  pub(crate) fn read_bytes(&mut self, len: usize) -> Result<&'de [u8], WireErr> {
    let (head, rest) = self.bytes.split_at_checked(len).ok_or(WireErr::UnexpectedEnd)?;
    self.bytes = rest;
    Ok(head)
  }

  #[inline]
  pub(crate) fn read_varint_u64(&mut self) -> Result<u64, WireErr> {
    let b0 = self.read_byte()?;
    if b0 < 0x80 {
      return Ok(u64::from(b0));
    }
    self.read_varint_u64_slow(b0)
  }

  #[cold]
  fn read_varint_u64_slow(&mut self, b0: u8) -> Result<u64, WireErr> {
    let mut out = u64::from(b0 & 0x7F);
    let mut shift = 7u32;
    loop {
      let b = self.read_byte()?;
      if shift == 63 && b > 1 {
        return Err(WireErr::BadVarint);
      }
      out |= u64::from(b & 0x7F) << shift;
      if b < 0x80 {
        return Ok(out);
      }
      shift += 7;
    }
  }

  #[inline]
  pub(crate) fn read_varint_usize(&mut self) -> Result<usize, WireErr> {
    usize::try_from(self.read_varint_u64()?).map_err(|_| WireErr::BadVarint)
  }

  #[inline]
  pub(crate) fn read_varint_u128(&mut self) -> Result<u128, WireErr> {
    let b0 = self.read_byte()?;
    if b0 < 0x80 {
      return Ok(u128::from(b0));
    }
    self.read_varint_u128_slow(b0)
  }

  #[cold]
  fn read_varint_u128_slow(&mut self, b0: u8) -> Result<u128, WireErr> {
    let mut out = u128::from(b0 & 0x7F);
    let mut shift = 7u32;
    loop {
      let b = self.read_byte()?;
      if shift == 126 && b > 3 {
        return Err(WireErr::BadVarint);
      }
      out |= u128::from(b & 0x7F) << shift;
      if b < 0x80 {
        return Ok(out);
      }
      shift += 7;
    }
  }

  #[inline]
  pub(crate) fn read_len_bytes(&mut self) -> Result<&'de [u8], WireErr> {
    let len = self.read_varint_usize()?;
    self.read_bytes(len)
  }

  #[inline]
  pub(crate) fn read_str(&mut self) -> Result<&'de str, WireErr> {
    let slice = self.read_len_bytes()?;
    core::str::from_utf8(slice).map_err(|_| WireErr::BadUtf8)
  }
}

#[inline]
pub(crate) fn push_varint_u64(out: &mut Vec<u8>, mut v: u64) {
  if v < 0x80 {
    out.push(v as u8);
    return;
  }
  while v >= 0x80 {
    out.push((v as u8) | 0x80);
    v >>= 7;
  }
  out.push(v as u8);
}

#[inline]
pub(crate) fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
  push_varint_u64(out, bytes.len() as u64);
  out.extend_from_slice(bytes);
}
