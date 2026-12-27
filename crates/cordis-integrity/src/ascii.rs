//! Zero-allocation `#![no_std]` integer-to-ASCII formatting, parsing, and SWAR byte-scan helpers.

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
pub fn parse_ascii_u64(b: &[u8]) -> Option<u64> {
  if b.is_empty() || b[0].wrapping_sub(b'0') > 9 {
    return None;
  }
  b.iter().try_fold(0u64, |acc, &c| {
    let d = c.wrapping_sub(b'0');
    (d <= 9).then(|| acc.checked_mul(10)?.checked_add(u64::from(d))).flatten()
  })
}

/// Two-digit decimal lookup table (`00`..`99`).
pub const DEC_DIGITS_LUT: &[u8; 200] =
  b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
#[inline]
fn write_pair(buf: &mut [u8], i: &mut usize, pair: usize) {
  let idx = pair * 2;
  *i -= 2;
  buf[*i] = DEC_DIGITS_LUT[idx];
  buf[*i + 1] = DEC_DIGITS_LUT[idx + 1];
}
#[inline]
fn fmt_u64_into(mut v: u64, buf: &mut [u8]) -> usize {
  let mut i = buf.len();
  while v >= 100 {
    write_pair(buf, &mut i, (v % 100) as usize);
    v /= 100;
  }
  if v >= 10 {
    write_pair(buf, &mut i, v as usize);
  } else {
    i -= 1;
    buf[i] = b'0' + (v as u8);
  }
  i
}
#[inline]
pub fn fmt_u64(v: u64, buf: &mut [u8; 20]) -> &[u8] {
  let i = fmt_u64_into(v, buf);
  &buf[i..]
}
#[inline]
pub fn fmt_i64(v: i64, buf: &mut [u8; 21]) -> &[u8] {
  let mut i = fmt_u64_into(v.unsigned_abs(), buf);
  if v < 0 {
    i -= 1;
    buf[i] = b'-';
  }
  &buf[i..]
}
#[inline]
pub fn fmt_u128(mut v: u128, buf: &mut [u8; 40]) -> &[u8] {
  let mut i = 40;
  while v > u64::MAX as u128 {
    let mut chunk = (v % 1_000_000_000_000_000_000) as u64;
    v /= 1_000_000_000_000_000_000;
    for _ in 0..9 {
      write_pair(buf, &mut i, (chunk % 100) as usize);
      chunk /= 100;
    }
  }
  let start = fmt_u64_into(v as u64, &mut buf[..i]);
  &buf[start..]
}
