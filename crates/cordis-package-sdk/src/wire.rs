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

  #[inline(always)]
  pub(crate) fn read_byte(&mut self) -> Result<u8, WireErr> {
    let (&b, rest) = self.bytes.split_first().ok_or(WireErr::UnexpectedEnd)?;
    self.bytes = rest;
    Ok(b)
  }

  #[inline(always)]
  pub(crate) fn read_bytes(&mut self, len: usize) -> Result<&'de [u8], WireErr> {
    let (head, rest) = self.bytes.split_at_checked(len).ok_or(WireErr::UnexpectedEnd)?;
    self.bytes = rest;
    Ok(head)
  }

  #[inline(always)]
  pub(crate) fn read_varint_u64(&mut self) -> Result<u64, WireErr> {
    let (&b0, rest) = self.bytes.split_first().ok_or(WireErr::UnexpectedEnd)?;
    if b0 < 0x80 {
      self.bytes = rest;
      return Ok(u64::from(b0));
    }
    self.read_varint_u64_slow()
  }

  #[cold]
  fn read_varint_u64_slow(&mut self) -> Result<u64, WireErr> {
    let (val, rest) = cordis_integrity::codec::read_varint_u64(self.bytes).map_err(|err| match err {
      cordis_integrity::codec::VarintError::Eof => WireErr::UnexpectedEnd,
      cordis_integrity::codec::VarintError::Overflow | cordis_integrity::codec::VarintError::NonCanonical => WireErr::BadVarint,
    })?;
    self.bytes = rest;
    Ok(val)
  }

  #[inline(always)]
  pub(crate) fn read_varint_usize(&mut self) -> Result<usize, WireErr> {
    let (&b0, rest) = self.bytes.split_first().ok_or(WireErr::UnexpectedEnd)?;
    if b0 < 0x80 {
      self.bytes = rest;
      return Ok(usize::from(b0));
    }
    usize::try_from(self.read_varint_u64_slow()?).map_err(|_| WireErr::BadVarint)
  }

  #[inline(always)]
  pub(crate) fn read_len_bytes(&mut self) -> Result<&'de [u8], WireErr> {
    let len = self.read_varint_usize()?;
    self.read_bytes(len)
  }

  #[inline(always)]
  pub(crate) fn read_str(&mut self) -> Result<&'de str, WireErr> {
    let slice = self.read_len_bytes()?;
    core::str::from_utf8(slice).map_err(|_| WireErr::BadUtf8)
  }
}

pub(crate) use cordis_integrity::codec::write_varint_u64 as push_varint_u64;

#[inline]
pub(crate) fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
  push_varint_u64(out, bytes.len() as u64);
  out.extend_from_slice(bytes);
}
