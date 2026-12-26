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
pub(crate) fn find_byte_swar(bytes: &[u8], word_hit: impl Fn(u64) -> u64, byte_hit: impl Fn(u8) -> bool) -> Option<usize> {
  let (chunks, rem) = bytes.as_chunks::<8>();
  for (ci, chunk) in chunks.iter().enumerate() {
    if word_hit(u64::from_ne_bytes(*chunk)) != 0 {
      let base = ci * 8;
      for (j, &c) in chunk.iter().enumerate() {
        if byte_hit(c) {
          return Some(base + j);
        }
      }
    }
  }
  let tail = chunks.len() * 8;
  for (j, &c) in rem.iter().enumerate() {
    if byte_hit(c) {
      return Some(tail + j);
    }
  }
  None
}

#[inline]
pub(crate) fn trim_http_ows(s: &str) -> &str {
  let bytes = s.as_bytes();
  let mut start = 0;
  let mut end = bytes.len();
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

#[inline]
pub fn decode_percent_lenient(input: &str) -> std::borrow::Cow<'_, str> {
  let b = input.as_bytes();
  let mut i = 0;
  while i + 2 < b.len() {
    if b[i] == b'%' && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
      return cordis_http::decode_percent_lenient(input);
    }
    i += 1;
  }
  std::borrow::Cow::Borrowed(input)
}
pub fn format_http_date(s: u64) -> Option<String> {
  (s <= 253_402_300_799).then(|| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s)).map(httpdate::fmt_http_date)).flatten()
}
fn mtime_to_system_time(mtime_ms: Option<i64>) -> Option<std::time::SystemTime> {
  mtime_ms.filter(|&m| m >= 0).and_then(|m| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs((m / 1000) as u64)))
}
pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  #[inline]
  fn strip(s: &str) -> &str {
    let t = trim_http_ows(s);
    t.strip_prefix("W/").unwrap_or(t)
  }
  #[cfg(not(target_arch = "wasm32"))]
  let inm = h.get_ntex_joined(&ntex::http::header::IF_NONE_MATCH);
  #[cfg(target_arch = "wasm32")]
  let inm = h.get_joined("if-none-match");
  if let Some(inm) = inm {
    let t = trim_http_ows(&inm);
    if t == "*" {
      return true;
    }
    let Some(e) = etag else { return false };
    let target = strip(e);
    return t.split(',').any(|x| strip(x) == target);
  }
  #[cfg(not(target_arch = "wasm32"))]
  let ims = h.get_ntex_joined(&ntex::http::header::IF_MODIFIED_SINCE);
  #[cfg(target_arch = "wasm32")]
  let ims = h.get_joined("if-modified-since");
  let (Some(ims), Some(res_time)) = (ims, mtime_to_system_time(mtime_ms)) else { return false };
  httpdate::parse_http_date(trim_http_ows(&ims)).is_ok_and(|ims_time| res_time <= ims_time)
}
/// Evaluates an `If-Range` precondition per RFC 9110 §13.1.5.
pub fn if_range_matches(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  #[cfg(not(target_arch = "wasm32"))]
  let ir = h.get_ntex_joined(&ntex::http::header::IF_RANGE);
  #[cfg(target_arch = "wasm32")]
  let ir = h.get_joined("if-range");
  let Some(ir) = ir else { return true };
  let val = trim_http_ows(&ir);
  if val.is_empty() || val.starts_with("W/") || val.starts_with("w/") {
    return false;
  }
  if val.starts_with('"') {
    return val.len() >= 2 && val.ends_with('"') && etag.is_some_and(|e| !e.starts_with("W/") && !e.starts_with("w/") && e == val);
  }
  mtime_to_system_time(mtime_ms).is_some_and(|res_time| httpdate::parse_http_date(val).is_ok_and(|ir_time| res_time == ir_time))
}
