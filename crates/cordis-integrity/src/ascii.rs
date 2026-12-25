//! Zero-allocation `#![no_std]` integer-to-ASCII formatting helpers.

/// Two-digit decimal lookup table (`00`..`99`).
pub const DEC_DIGITS_LUT: &[u8; 200] =
  b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

macro_rules! fmt_unsigned_into {
  ($v:expr, $buf:expr) => {{
    let mut v = $v;
    let mut i = $buf.len();
    while v >= 100 {
      let rem = ((v % 100) as usize) * 2;
      v /= 100;
      i -= 2;
      $buf[i] = DEC_DIGITS_LUT[rem];
      $buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
    }
    if v >= 10 {
      let rem = (v as usize) * 2;
      i -= 2;
      $buf[i] = DEC_DIGITS_LUT[rem];
      $buf[i + 1] = DEC_DIGITS_LUT[rem + 1];
    } else {
      i -= 1;
      $buf[i] = b'0' + (v as u8);
    }
    i
  }};
}

#[inline]
pub fn fmt_u64(v: u64, buf: &mut [u8; 20]) -> &[u8] {
  if v < 10 {
    buf[19] = b'0' + (v as u8);
    return &buf[19..];
  }
  let i = fmt_unsigned_into!(v, buf);
  &buf[i..]
}

#[inline]
pub fn fmt_i64(v: i64, buf: &mut [u8; 21]) -> &[u8] {
  let mut i = fmt_unsigned_into!(v.unsigned_abs(), buf);
  if v < 0 {
    i -= 1;
    buf[i] = b'-';
  }
  &buf[i..]
}

#[inline]
pub fn fmt_u128(v: u128, buf: &mut [u8; 40]) -> &[u8] {
  if v < 10 {
    buf[39] = b'0' + (v as u8);
    return &buf[39..];
  }
  let i = fmt_unsigned_into!(v, buf);
  &buf[i..]
}
