//! `#![no_std]` + `alloc` RFC 9110 HTTP token and field-value validation.

use alloc::string::String;

const TCHAR_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') {
      t[i] = 1;
    }
    i += 1;
  }
  t
};

const FIELD_VAL_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    if b == b'\t' || (b >= 0x20 && b != 0x7F) {
      t[i] = 1;
    }
    i += 1;
  }
  t
};

/// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
#[inline]
pub fn is_valid_http_token(s: &str) -> bool {
  let bytes = s.as_bytes();
  if bytes.is_empty() {
    return false;
  }
  let (chunks, rem) = bytes.as_chunks::<4>();
  for c in chunks {
    if (TCHAR_LUT[c[0] as usize] & TCHAR_LUT[c[1] as usize] & TCHAR_LUT[c[2] as usize] & TCHAR_LUT[c[3] as usize]) == 0 {
      return false;
    }
  }
  rem.iter().all(|&b| TCHAR_LUT[b as usize] != 0)
}

/// Returns `true` if `bytes` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`).
#[inline]
pub fn is_valid_http_field_value_bytes(bytes: &[u8]) -> bool {
  const LO: u64 = 0x2020_2020_2020_2020;
  const ONE: u64 = 0x0101_0101_0101_0101;
  const HI: u64 = 0x8080_8080_8080_8080;
  let (chunks, rem) = bytes.as_chunks::<8>();
  for chunk in chunks {
    let w = u64::from_ne_bytes(*chunk);
    // Fast-path: all 8 bytes in 0x20..=0x7E (printable ASCII).
    if ((w.wrapping_sub(LO) | w.wrapping_add(ONE)) & HI) != 0 && !chunk.iter().all(|&b| FIELD_VAL_LUT[b as usize] != 0) {
      return false;
    }
  }
  rem.iter().all(|&b| FIELD_VAL_LUT[b as usize] != 0)
}

/// Returns `true` if `value` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`),
/// allowing HTAB (`0x09`), `0x20..=0x7E`, and `>= 0x80` while rejecting C0 controls (`0x00..=0x08`, `0x0A..=0x1F`) and DEL (`0x7F`).
#[inline]
pub fn is_valid_http_field_value(value: &str) -> bool {
  is_valid_http_field_value_bytes(value.as_bytes())
}

/// Returns `true` if `s` is a valid RFC 9110 HTTP header value.
#[inline]
pub fn is_valid_http_header_value(s: &str) -> bool {
  is_valid_http_field_value(s)
}

/// Validates all `(name, value)` HTTP headers in O(n) with zero heap allocations,
/// rejecting invalid RFC 9110 header names, C0 control bytes, and DEL (`0x7F`).
#[inline]
pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
  for (name, value) in headers {
    if !is_valid_http_token(name) {
      return Err("invalid HTTP header name");
    }
    if !is_valid_http_field_value(value) {
      return Err("invalid HTTP header value");
    }
  }
  Ok(())
}
