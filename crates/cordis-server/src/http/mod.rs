pub mod accept;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub mod compression;
pub mod cookie;
pub mod sse;

use crate::Headers;

#[inline]
pub(crate) fn has_zero_byte(v: u64) -> u64 {
  v.wrapping_sub(0x0101_0101_0101_0101) & !v & 0x8080_8080_8080_8080
}

#[inline]
pub(crate) fn scan_lut_or(bytes: &[u8], lut: &[u8; 256]) -> u8 {
  let (mut acc, (chunks, rem)) = (0u8, bytes.as_chunks::<4>());
  for c in chunks {
    acc |= lut[c[0] as usize] | lut[c[1] as usize] | lut[c[2] as usize] | lut[c[3] as usize];
  }
  for &b in rem {
    acc |= lut[b as usize];
  }
  acc
}

#[inline]
pub(crate) fn find_byte_swar(bytes: &[u8], word_hit: impl Fn(u64) -> u64, byte_hit: impl Fn(u8) -> bool) -> Option<usize> {
  let (chunks, rem) = bytes.as_chunks::<8>();
  for (ci, chunk) in chunks.iter().enumerate() {
    if word_hit(u64::from_ne_bytes(*chunk)) != 0 {
      return chunk.iter().position(|&c| byte_hit(c)).map(|j| ci * 8 + j);
    }
  }
  rem.iter().position(|&c| byte_hit(c)).map(|j| chunks.len() * 8 + j)
}

#[inline]
pub(crate) fn trim_http_ows(s: &str) -> &str {
  let (bytes, mut start, mut end) = (s.as_bytes(), 0, s.len());
  while start < end && matches!(bytes[start], b' ' | b'\t') {
    start += 1;
  }
  while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
    end -= 1;
  }
  &s[start..end]
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "static-files", feature = "compression")))]
pub(crate) fn append_vary_accept_encoding(h: &mut Headers) {
  if !h.get_all_iter("vary").any(|v| {
    v.split(',').any(|p| {
      let p = trim_http_ows(p);
      p == "*" || p.eq_ignore_ascii_case("accept-encoding")
    })
  }) {
    h.append_sanitized("vary", "Accept-Encoding");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn sanitized_header_value(s: &str) -> Option<ntex::http::header::HeaderValue> {
  ntex::http::header::HeaderValue::from_bytes(cordis_http::sanitize_header_value(s).as_bytes()).ok()
}

pub fn decode_percent_lenient(input: &str) -> std::borrow::Cow<'_, str> {
  let (b, mut i) = (input.as_bytes(), 0);
  while let Some(rel) = b[i..].iter().position(|&c| c == b'%') {
    let p = i + rel;
    if p + 2 < b.len() && b[p + 1].is_ascii_hexdigit() && b[p + 2].is_ascii_hexdigit() {
      return cordis_http::decode_percent_lenient(input);
    }
    i = p + 1;
  }
  std::borrow::Cow::Borrowed(input)
}

pub fn format_http_date(s: u64) -> Option<String> {
  (s <= 253_402_300_799).then(|| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s)).map(httpdate::fmt_http_date)).flatten()
}
fn mtime_to_system_time(mtime_ms: Option<i64>) -> Option<std::time::SystemTime> {
  mtime_ms.filter(|&m| m >= 0).and_then(|m| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs((m / 1000) as u64)))
}
macro_rules! get_hdr {
  ($h:expr, $ntex:ident, $str:literal) => {{
    #[cfg(not(target_arch = "wasm32"))]
    {
      $h.get_ntex_joined(&ntex::http::header::$ntex)
    }
    #[cfg(target_arch = "wasm32")]
    {
      $h.get_joined($str)
    }
  }};
}
pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  fn strip_weak(s: &str) -> &str {
    let t = trim_http_ows(s);
    t.strip_prefix("W/").unwrap_or(t)
  }
  if let Some(inm) = get_hdr!(h, IF_NONE_MATCH, "if-none-match") {
    let t = trim_http_ows(&inm);
    return t == "*"
      || etag.is_some_and(|e| {
        let target = strip_weak(e);
        t.split(',').any(|x| strip_weak(x) == target)
      });
  }
  let (Some(ims), Some(res_time)) = (get_hdr!(h, IF_MODIFIED_SINCE, "if-modified-since"), mtime_to_system_time(mtime_ms)) else { return false };
  httpdate::parse_http_date(trim_http_ows(&ims)).is_ok_and(|ims_time| res_time <= ims_time)
}
/// Evaluates an `If-Range` precondition per RFC 9110 §13.1.5.
pub fn if_range_matches(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  let Some(ir) = get_hdr!(h, IF_RANGE, "if-range") else { return true };
  let val = trim_http_ows(&ir);
  if val.is_empty() || val.starts_with("W/") || val.starts_with("w/") {
    return false;
  }
  if val.starts_with('"') {
    return val.len() >= 2 && val.ends_with('"') && etag.is_some_and(|e| !e.starts_with("W/") && !e.starts_with("w/") && e == val);
  }
  mtime_to_system_time(mtime_ms).is_some_and(|res_time| httpdate::parse_http_date(val).is_ok_and(|ir_time| res_time == ir_time))
}
