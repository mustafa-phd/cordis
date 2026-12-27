//! `#![no_std]` + `alloc` RFC 9110 HTTP token/field-value validation and strict percent-decoding.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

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
fn is_valid_port(bytes: &[u8]) -> bool {
  !bytes.is_empty() && bytes.iter().try_fold(0u32, |v, &b| b.is_ascii_digit().then(|| v * 10 + u32::from(b - b'0')).filter(|&n| n <= u32::from(u16::MAX))).is_some()
}
pub fn is_valid_http_host_bytes(bytes: &[u8]) -> bool {
  let Some((&first, tail)) = bytes.split_first() else { return false };
  if first == b'[' {
    let Some(i) = tail.iter().position(|&b| b == b']').filter(|&i| i > 0) else { return false };
    let rest = &tail[i + 1..];
    return core::str::from_utf8(&tail[..i]).ok().and_then(|s| s.parse::<core::net::Ipv6Addr>().ok()).is_some() && (rest.is_empty() || (rest[0] == b':' && is_valid_port(&rest[1..])));
  }
  match bytes.iter().position(|&b| b == b':') {
    Some(i) => i > 0 && bytes[..i].iter().all(|&b| !matches!(b, b'[' | b']') && HOST_LUT[b as usize] != 0) && is_valid_port(&bytes[i + 1..]),
    None => bytes.iter().all(|&b| !matches!(b, b'[' | b']') && HOST_LUT[b as usize] != 0),
  }
}
pub fn is_valid_http_host(s: &str) -> bool {
  is_valid_http_host_bytes(s.as_bytes())
}
pub fn validate_authority_and_host<'a>(authority: Option<&'a str>, hosts: impl IntoIterator<Item = &'a [u8]>) -> Result<Option<&'a str>, &'static str> {
  (!authority.is_some_and(|a| !is_valid_http_host(a))).then_some(()).ok_or("invalid HTTP authority")?;
  let mut host: Option<&'a [u8]> = None;
  for h in hosts {
    host.is_none().then_some(()).ok_or("duplicate HTTP Host header")?;
    is_valid_http_host_bytes(h).then_some(()).ok_or("invalid HTTP Host header")?;
    host = Some(h);
  }
  match (authority, host) {
    (Some(auth), Some(h)) => auth.as_bytes().eq_ignore_ascii_case(h).then_some(Some(auth)).ok_or("conflicting HTTP authority and Host header"),
    (Some(auth), None) => Ok(Some(auth)),
    (None, Some(h)) => Ok(core::str::from_utf8(h).ok()),
    (None, None) => Ok(None),
  }
}
#[inline]
pub fn is_valid_http_token(s: &str) -> bool {
  let bytes = s.as_bytes();
  let (chunks, rem) = bytes.as_chunks::<4>();
  !bytes.is_empty()
    && chunks.iter().all(|c| (TCHAR_LUT[c[0] as usize] & TCHAR_LUT[c[1] as usize] & TCHAR_LUT[c[2] as usize] & TCHAR_LUT[c[3] as usize]) != 0)
    && rem.iter().all(|&b| TCHAR_LUT[b as usize] != 0)
}
#[inline]
pub fn is_valid_http_field_value_bytes(bytes: &[u8]) -> bool {
  const LO: u64 = 0x2020_2020_2020_2020;
  const ONE: u64 = 0x0101_0101_0101_0101;
  const HI: u64 = 0x8080_8080_8080_8080;
  let (chunks, rem) = bytes.as_chunks::<8>();
  chunks.iter().all(|chunk| {
    let w = u64::from_ne_bytes(*chunk);
    ((w.wrapping_sub(LO) | w.wrapping_add(ONE)) & HI) == 0 || chunk.iter().all(|&b| HTTP_FIELD_VAL_LUT[b as usize] != 0)
  }) && rem.iter().all(|&b| HTTP_FIELD_VAL_LUT[b as usize] != 0)
}
pub fn is_valid_http_field_value(value: &str) -> bool {
  is_valid_http_field_value_bytes(value.as_bytes())
}
pub fn is_valid_http_header_value(s: &str) -> bool {
  is_valid_http_field_value(s)
}
pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
  headers.iter().try_for_each(|(n, v)| {
    is_valid_http_token(n).then_some(()).ok_or("invalid HTTP header name")?;
    is_valid_http_field_value(v).then_some(()).ok_or("invalid HTTP header value")
  })
}

#[inline]
fn find_percent(b: &[u8]) -> Option<usize> {
  let (chunks, rem) = b.as_chunks::<8>();
  for (ci, chunk) in chunks.iter().enumerate() {
    if crate::ascii::has_byte_swar(u64::from_ne_bytes(*chunk), b'%') {
      return chunk.iter().position(|&c| c == b'%').map(|j| ci * 8 + j);
    }
  }
  rem.iter().position(|&c| c == b'%').map(|j| chunks.len() * 8 + j)
}
#[cold]
#[inline(never)]
fn decode_percent_strict_raw(b: &[u8], mut pct: usize, mut push: impl FnMut(&[u8]) -> Result<(), &'static str>) -> Result<(), &'static str> {
  let mut pos = 0usize;
  loop {
    let hi = b.get(pct + 1).and_then(|&c| crate::codec::hex_nibble(c)).ok_or("malformed percent-encoding")?;
    let lo = b.get(pct + 2).and_then(|&c| crate::codec::hex_nibble(c)).ok_or("malformed percent-encoding")?;
    push(&b[pos..pct])?;
    push(&[(hi << 4) | lo])?;
    pos = pct + 3;
    match find_percent(&b[pos..]) {
      Some(rel) => pct = pos + rel,
      None => return push(&b[pos..]),
    }
  }
}
#[inline]
pub fn decode_percent_strict_into(input: &str, dst: &mut [u8]) -> Result<usize, &'static str> {
  let b = input.as_bytes();
  let Some(pct) = find_percent(b) else {
    dst.get_mut(..b.len()).ok_or("destination buffer too small")?.copy_from_slice(b);
    return Ok(b.len());
  };
  let mut w = 0usize;
  decode_percent_strict_raw(b, pct, |s| {
    let next = w.checked_add(s.len()).ok_or("destination buffer too small")?;
    dst.get_mut(w..next).ok_or("destination buffer too small")?.copy_from_slice(s);
    w = next;
    Ok(())
  })?;
  core::str::from_utf8(&dst[..w]).map_err(|_| "invalid UTF-8")?;
  Ok(w)
}
#[inline]
pub fn decode_percent_strict_cow(input: &str) -> Result<Cow<'_, str>, &'static str> {
  let b = input.as_bytes();
  let Some(pct) = find_percent(b) else { return Ok(Cow::Borrowed(input)) };
  let mut out = Vec::with_capacity(b.len().saturating_sub(2));
  decode_percent_strict_raw(b, pct, |s| {
    out.extend_from_slice(s);
    Ok(())
  })?;
  String::from_utf8(out).map(Cow::Owned).map_err(|_| "invalid UTF-8")
}
#[inline]
pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
  decode_percent_strict_cow(input).map(Cow::into_owned)
}
