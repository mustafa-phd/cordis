//! Zero-allocation `#![no_std]` integer-to-ASCII formatting helpers.

/// Two-digit decimal lookup table (`00`..`99`).
pub const DEC_DIGITS_LUT: &[u8; 200] =
  b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
pub fn fmt_u64(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
  if v < 10 {
    buf[19] = b'0' + (v as u8);
    return &buf[19..];
  }
  let mut i = 20usize;
  while v >= 100 {
    let rem = ((v % 100) as usize) * 2;
    v /= 100;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  }
  if v >= 10 {
    let rem = (v as usize) * 2;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  } else {
    i -= 1;
    buf[i] = b'0' + (v as u8);
  }
  &buf[i..]
}

#[inline]
pub fn fmt_i64(v: i64, buf: &mut [u8; 21]) -> &[u8] {
  let neg = v < 0;
  let mut u = v.unsigned_abs();
  let mut i = 21usize;
  while u >= 100 {
    let rem = ((u % 100) as usize) * 2;
    u /= 100;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  }
  if u >= 10 {
    let rem = (u as usize) * 2;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  } else {
    i -= 1;
    buf[i] = b'0' + (u as u8);
  }
  if neg {
    i -= 1;
    buf[i] = b'-';
  }
  &buf[i..]
}

#[inline]
pub fn fmt_u128(mut v: u128, buf: &mut [u8; 40]) -> &[u8] {
  if v < 10 {
    buf[39] = b'0' + (v as u8);
    return &buf[39..];
  }
  let mut i = 40usize;
  while v >= 100 {
    let rem = ((v % 100) as usize) * 2;
    v /= 100;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  }
  if v >= 10 {
    let rem = (v as usize) * 2;
    i -= 2;
    buf[i] = DEC_DIGITS_LUT[rem];
    buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
  } else {
    i -= 1;
    buf[i] = b'0' + (v as u8);
  }
  &buf[i..]
}
