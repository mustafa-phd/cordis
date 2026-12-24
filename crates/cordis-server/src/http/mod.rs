pub mod accept;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub mod compression;
pub mod cookie;
pub mod sse;

use crate::Headers;

#[cfg(all(not(target_arch = "wasm32"), any(feature = "static-files", feature = "compression")))]
pub(crate) fn append_vary_accept_encoding(h: &mut Headers) {
  if !h.get_all_iter("vary").any(|v| v.split(',').any(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("accept-encoding"))) {
    h.append_sanitized("vary", "Accept-Encoding");
  }
}

pub use cordis_http::decode_percent_lenient;
pub fn format_http_date(s: u64) -> Option<String> {
  (s <= 253_402_300_799).then(|| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s)).map(httpdate::fmt_http_date)).flatten()
}
fn mtime_to_system_time(mtime_ms: Option<i64>) -> Option<std::time::SystemTime> {
  mtime_ms.filter(|&m| m >= 0).and_then(|m| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs((m / 1000) as u64)))
}
pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  fn strip(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix("W/").unwrap_or(t)
  }
  if let Some(inm) = h.get_joined("if-none-match") {
    let t = inm.trim();
    return t == "*" || etag.is_some_and(|e| t.split(',').any(|x| strip(x) == strip(e)));
  }
  let (Some(ims), Some(res_time)) = (h.get_joined("if-modified-since"), mtime_to_system_time(mtime_ms)) else { return false };
  httpdate::parse_http_date(ims.trim()).is_ok_and(|ims_time| res_time <= ims_time)
}
/// Evaluates an `If-Range` precondition per RFC 9110 §13.1.5.
pub fn if_range_matches(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  let Some(ir) = h.get_joined("if-range") else { return true };
  let val = ir.trim();
  if val.is_empty() || val.starts_with("W/") || val.starts_with("w/") {
    return false;
  }
  if val.starts_with('"') {
    return val.len() >= 2 && val.ends_with('"') && etag.is_some_and(|e| !e.starts_with("W/") && !e.starts_with("w/") && e == val);
  }
  mtime_to_system_time(mtime_ms).is_some_and(|res_time| httpdate::parse_http_date(val).is_ok_and(|ir_time| res_time == ir_time))
}
