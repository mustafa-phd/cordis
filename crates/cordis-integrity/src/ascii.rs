//! Zero-allocation `#![no_std]` integer-to-ASCII formatting, parsing, and SWAR byte-scan helpers.

use alloc::{string::String, vec::Vec};

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
#[inline(always)]
pub const fn has_zero_byte(v: u64) -> u64 {
  !(((v & SWAR_7F) + SWAR_7F) | v | SWAR_7F)
}
#[inline(always)]
pub const fn has_byte_swar_mask(w: u64, byte: u8) -> u64 {
  has_zero_byte(w ^ (byte as u64 * SWAR_LO))
}
#[inline(always)]
pub const fn has_byte_swar(w: u64, byte: u8) -> bool {
  has_byte_swar_mask(w, byte) != 0
}
#[inline]
pub fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
  let (chunks, rem) = haystack.as_chunks::<8>();
  chunks
    .iter()
    .enumerate()
    .find_map(|(ci, c)| has_byte_swar(u64::from_ne_bytes(*c), needle).then(|| c.iter().position(|&x| x == needle).map(|j| ci * 8 + j)).flatten())
    .or_else(|| rem.iter().position(|&c| c == needle).map(|j| chunks.len() * 8 + j))
}
#[inline]
pub fn parse_ascii_u64(b: &[u8]) -> Option<u64> {
  b.first().filter(|&&c| c.wrapping_sub(b'0') <= 9)?;
  b.iter().try_fold(0u64, |acc, &c| {
    let d = c.wrapping_sub(b'0');
    (d <= 9).then(|| acc.checked_mul(10)?.checked_add(u64::from(d))).flatten()
  })
}

/// Two-digit decimal lookup table (`00`..`99`).
pub const DEC_DIGITS_LUT: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";
#[inline(always)]
fn fmt_u64_into<const N: usize>(mut v: u64, buf: &mut [u8; N]) -> usize {
  let mut i = N;
  while v >= 100 {
    let d = ((v % 100) as usize) * 2;
    v /= 100;
    i = i.saturating_sub(2);
    buf[i] = DEC_DIGITS_LUT[d];
    buf[i + 1] = DEC_DIGITS_LUT[d + 1];
  }
  if v >= 10 {
    let d = (v as usize) * 2;
    i = i.saturating_sub(2);
    buf[i] = DEC_DIGITS_LUT[d];
    buf[i + 1] = DEC_DIGITS_LUT[d + 1];
  } else {
    i = i.saturating_sub(1);
    buf[i] = b'0' + (v as u8);
  }
  i
}
#[inline(always)]
pub fn fmt_u64(v: u64, buf: &mut [u8; 20]) -> &[u8] {
  let i = fmt_u64_into(v, buf);
  &buf[i..]
}
#[inline(always)]
pub fn push_u64(out: &mut String, v: u64) {
  let mut buf = [0u8; 20];
  if let Ok(s) = core::str::from_utf8(fmt_u64(v, &mut buf)) {
    out.push_str(s);
  }
}
#[inline(always)]
pub fn push_u64_bytes(out: &mut Vec<u8>, v: u64) {
  let mut buf = [0u8; 20];
  out.extend_from_slice(fmt_u64(v, &mut buf));
}
#[inline(always)]
pub fn fmt_i64(v: i64, buf: &mut [u8; 21]) -> &[u8] {
  let mut i = fmt_u64_into(v.unsigned_abs(), buf);
  if v < 0 {
    i = i.saturating_sub(1);
    buf[i] = b'-';
  }
  &buf[i..]
}
#[inline]
pub fn fmt_u128(mut v: u128, buf: &mut [u8; 40]) -> &[u8] {
  let mut i = 40;
  while v > u64::MAX as u128 {
    let (mut chunk, next) = ((v % 1_000_000_000_000_000_000) as u64, v / 1_000_000_000_000_000_000);
    v = next;
    for _ in 0..9 {
      let d = ((chunk % 100) as usize) * 2;
      chunk /= 100;
      i -= 2;
      buf[i] = DEC_DIGITS_LUT[d];
      buf[i + 1] = DEC_DIGITS_LUT[d + 1];
    }
  }
  let mut tmp = [0u8; 20];
  let s = fmt_u64(v as u64, &mut tmp);
  i -= s.len();
  buf[i..i + s.len()].copy_from_slice(s);
  &buf[i..]
}
