//! `#![no_std]` + `alloc` RFC 9110 HTTP token and field-value validation.

use alloc::string::String;

macro_rules! byte_lut {
  (|$b:ident| $pred:expr) => {{
    let (mut t, mut i) = ([0u8; 256], 0usize);
    while i < 256 {
      let $b = i as u8;
      t[i] = ($pred) as u8;
      i += 1;
    }
    t
  }};
}

const TCHAR_LUT: [u8; 256] = byte_lut!(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'));
pub const HTTP_FIELD_VAL_LUT: [u8; 256] = byte_lut!(|b| b == b'\t' || (b >= 0x20 && b != 0x7F));
const HOST_LUT: [u8; 256] =
  byte_lut!(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b'%' | b':' | b'[' | b']'));

#[inline]
fn is_valid_port(bytes: &[u8]) -> bool {
  if bytes.is_empty() {
    return false;
  }
  let mut val = 0u32;
  for &b in bytes {
    if !b.is_ascii_digit() {
      return false;
    }
    val = val * 10 + u32::from(b - b'0');
    if val > u32::from(u16::MAX) {
      return false;
    }
  }
  true
}

/// Returns `true` if `bytes` is a valid non-empty HTTP `Host` / authority (`host [ ":" port ]`),
/// rejecting empty values, control bytes, whitespace, non-ASCII bytes, forbidden delimiters
/// (`/`, `?`, `#`, `@`), and malformed IPv6 brackets or port suffixes.
#[inline]
pub fn is_valid_http_host_bytes(bytes: &[u8]) -> bool {
  let Some((&first, tail)) = bytes.split_first() else { return false };
  if first == b'[' {
    let mut i = 0;
    while i < tail.len() && tail[i] != b']' {
      i += 1;
    }
    if i == 0 || i == tail.len() {
      return false;
    }
    let inner = &tail[..i];
    if core::str::from_utf8(inner).ok().and_then(|s| s.parse::<core::net::Ipv6Addr>().ok()).is_none() {
      return false;
    }
    let rest = &tail[i + 1..];
    return rest.is_empty() || (rest[0] == b':' && is_valid_port(&rest[1..]));
  }
  for (i, &b) in bytes.iter().enumerate() {
    if b == b':' {
      return i > 0 && is_valid_port(&bytes[i + 1..]);
    }
    if b == b'[' || b == b']' || HOST_LUT[b as usize] == 0 {
      return false;
    }
  }
  true
}

/// Returns `true` if `s` is a valid non-empty HTTP `Host` / authority (`host [ ":" port ]`).
#[inline]
pub fn is_valid_http_host(s: &str) -> bool {
  is_valid_http_host_bytes(s.as_bytes())
}

/// Validates an optional request authority (`:authority` or absolute-form URI authority) against
/// zero or more `Host` header values in O(n) with zero heap allocations.
///
/// Rejects invalid authority or `Host` values, duplicate `Host` headers, and ASCII
/// case-insensitive mismatches between authority and `Host`. Returns the canonical validated
/// host string if either authority or `Host` was present.
#[inline]
pub fn validate_authority_and_host<'a>(authority: Option<&'a str>, hosts: impl IntoIterator<Item = &'a [u8]>) -> Result<Option<&'a str>, &'static str> {
  if let Some(auth) = authority
    && !is_valid_http_host(auth)
  {
    return Err("invalid HTTP authority");
  }
  let mut host: Option<&'a [u8]> = None;
  for h in hosts {
    if host.is_some() {
      return Err("duplicate HTTP Host header");
    }
    if !is_valid_http_host_bytes(h) {
      return Err("invalid HTTP Host header");
    }
    host = Some(h);
  }
  match (authority, host) {
    (Some(auth), Some(h)) => {
      if !auth.as_bytes().eq_ignore_ascii_case(h) {
        return Err("conflicting HTTP authority and Host header");
      }
      Ok(Some(auth))
    }
    (Some(auth), None) => Ok(Some(auth)),
    (None, Some(h)) => Ok(core::str::from_utf8(h).ok()),
    (None, None) => Ok(None),
  }
}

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
    if ((w.wrapping_sub(LO) | w.wrapping_add(ONE)) & HI) != 0 && !chunk.iter().all(|&b| HTTP_FIELD_VAL_LUT[b as usize] != 0) {
      return false;
    }
  }
  rem.iter().all(|&b| HTTP_FIELD_VAL_LUT[b as usize] != 0)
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
