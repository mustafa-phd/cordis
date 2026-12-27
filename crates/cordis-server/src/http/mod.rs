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
  let (chunks, rem) = bytes.as_chunks::<4>();
  chunks.iter().fold(0u8, |a, c| a | lut[c[0] as usize] | lut[c[1] as usize] | lut[c[2] as usize] | lut[c[3] as usize]) | rem.iter().fold(0u8, |a, &b| a | lut[b as usize])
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
  let b = s.as_bytes();
  if b.first().is_some_and(|&c| !matches!(c, b' ' | b'\t')) && b.last().is_some_and(|&c| !matches!(c, b' ' | b'\t')) {
    return s;
  }
  s.trim_matches([' ', '\t'])
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "static-files", feature = "compression")))]
pub(crate) fn append_vary_accept_encoding(h: &mut Headers) {
  if !h.get_all_iter("vary").any(|v| v.split(',').any(|p| matches!(trim_http_ows(p), "*" | "Accept-Encoding" | "accept-encoding") || trim_http_ows(p).eq_ignore_ascii_case("accept-encoding"))) {
    h.append_sanitized("vary", "Accept-Encoding");
  }
}
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn sanitized_header_value(s: &str) -> Option<ntex::http::header::HeaderValue> {
  ntex::http::header::HeaderValue::from_bytes(cordis_http::sanitize_header_value(s).as_bytes()).ok()
}
pub(crate) fn format_http_date_buf(s: u64) -> Option<[u8; 29]> {
  if s > 253_402_300_799 {
    return None;
  }
  thread_local! {
    static DATE_CACHE: std::cell::Cell<(u64, [u8; 29])> = const { std::cell::Cell::new((u64::MAX, [0u8; 29])) };
  }
  DATE_CACHE.with(|c| {
    let (ts, buf) = c.get();
    if ts == s {
      return Some(buf);
    }
    let arr: [u8; 29] = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s)).map(httpdate::fmt_http_date)?.as_bytes().try_into().ok()?;
    c.set((s, arr));
    Some(arr)
  })
}
pub fn format_http_date(s: u64) -> Option<String> {
  format_http_date_buf(s).and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
}
fn mtime_to_system_time(mtime_ms: Option<i64>) -> Option<std::time::SystemTime> {
  mtime_ms.filter(|&m| m >= 0).and_then(|m| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs((m / 1000) as u64)))
}
pub use cordis_http::decode_percent_lenient;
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
  let strip = |s| {
    let t = trim_http_ows(s);
    t.strip_prefix("W/").unwrap_or(t)
  };
  if let Some(inm) = get_hdr!(h, IF_NONE_MATCH, "if-none-match") {
    let t = trim_http_ows(&inm);
    return t == "*" || etag.is_some_and(|e| t.split(',').any(|x| strip(x) == strip(e)));
  }
  let (Some(ims), Some(res_time)) = (get_hdr!(h, IF_MODIFIED_SINCE, "if-modified-since"), mtime_to_system_time(mtime_ms)) else { return false };
  httpdate::parse_http_date(trim_http_ows(&ims)).is_ok_and(|ims_time| res_time <= ims_time)
}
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
