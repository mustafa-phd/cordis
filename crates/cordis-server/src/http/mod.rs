pub mod accept;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub mod compression;
pub mod cookie;
#[cfg(feature = "json")]
pub(crate) mod json;
pub mod sse;
use crate::Headers;

#[inline]
pub(crate) fn scan_lut_or(bytes: &[u8], lut: &[u8; 256]) -> u8 {
  let (chunks, rem) = bytes.as_chunks::<4>();
  let acc = chunks.iter().fold(0u8, |a, c| a | lut[c[0] as usize] | lut[c[1] as usize] | lut[c[2] as usize] | lut[c[3] as usize]);
  rem.iter().fold(acc, |a, &b| a | lut[b as usize])
}
#[inline]
pub(crate) fn trim_http_ows(s: &str) -> &str {
  let b = s.as_bytes();
  bail_if!(b.first().is_some_and(|&c| !matches!(c, b' ' | b'\t')) && b.last().is_some_and(|&c| !matches!(c, b' ' | b'\t')), s);
  s.trim_matches([' ', '\t'])
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "static-files", feature = "compression")))]
pub(crate) fn append_vary_accept_encoding(h: &mut Headers) {
  let has = h.get_all_iter("vary").any(|v| {
    v.split(',').any(|p| {
      let t = trim_http_ows(p);
      t == "*" || t.eq_ignore_ascii_case("accept-encoding")
    })
  });
  (!has).then(|| h.append_sanitized("vary", "Accept-Encoding"));
}
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn sanitized_header_value(s: &str) -> Option<ntex::http::header::HeaderValue> {
  ntex::http::header::HeaderValue::from_bytes(cordis_http::sanitize_header_value(s).as_bytes()).ok()
}
const MAX_HTTP_DATE_SECS: u64 = 253_402_300_799;
pub fn format_http_date(s: u64) -> Option<String> {
  format_http_date_buf(s).and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned))
}
fn mtime_to_system_time(mtime_ms: Option<i64>) -> Option<std::time::SystemTime> {
  mtime_ms.filter(|&m| m >= 0).and_then(|m| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs((m / 1000) as u64)))
}

struct DateCacheEntry {
  ts: u64,
  buf: [u8; 29],
  #[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
  hv: Option<ntex::http::header::HeaderValue>,
}

fn with_http_date_cache<R>(s: u64, f: impl FnOnce(&mut DateCacheEntry) -> R) -> Option<R> {
  (s <= MAX_HTTP_DATE_SECS).then_some(())?;
  thread_local! {
    static DATE_CACHE: std::cell::RefCell<DateCacheEntry> = const {
      std::cell::RefCell::new(DateCacheEntry {
        ts: u64::MAX,
        buf: [0u8; 29],
        #[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
        hv: None,
      })
    };
  }
  DATE_CACHE.with(|c| {
    let mut g = c.borrow_mut();
    if g.ts != s {
      let arr: [u8; 29] = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s)).map(httpdate::fmt_http_date)?.as_bytes().try_into().ok()?;
      g.ts = s;
      g.buf = arr;
      #[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
      {
        g.hv = None;
      }
    }
    Some(f(&mut g))
  })
}

fn format_http_date_buf(s: u64) -> Option<[u8; 29]> {
  with_http_date_cache(s, |e| e.buf)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
pub(crate) fn format_http_date_hv(s: u64) -> Option<ntex::http::header::HeaderValue> {
  with_http_date_cache(s, |e| {
    if e.hv.is_none() {
      e.hv = ntex::http::header::HeaderValue::from_bytes(&e.buf).ok();
    }
    e.hv.clone()
  })
  .flatten()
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
fn matches_if_none_match(header: &str, target: &str) -> bool {
  fn strip(s: &str) -> &str {
    let t = trim_http_ows(s);
    t.strip_prefix("W/").unwrap_or(t)
  }
  let target = strip(target);
  let check_tok = |raw: &str| {
    let tok = strip(raw);
    !tok.is_empty() && tok == target
  };
  let (bytes, mut start, mut in_quotes) = (header.as_bytes(), 0usize, false);
  for (i, &b) in bytes.iter().enumerate() {
    match b {
      b'"' => in_quotes = !in_quotes,
      b',' if !in_quotes => {
        if check_tok(&header[start..i]) {
          return true;
        }
        start = i + 1;
      }
      _ => {}
    }
  }
  !in_quotes && check_tok(&header[start..])
}
pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  if let Some(inm) = get_hdr!(h, IF_NONE_MATCH, "if-none-match") {
    let t = trim_http_ows(&inm);
    return t == "*" || etag.is_some_and(|e| matches_if_none_match(t, e));
  }
  let (Some(ims), Some(res_time)) = (get_hdr!(h, IF_MODIFIED_SINCE, "if-modified-since"), mtime_to_system_time(mtime_ms)) else { return false };
  httpdate::parse_http_date(trim_http_ows(&ims)).is_ok_and(|ims_time| res_time <= ims_time)
}
pub fn if_range_matches(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  let Some(ir) = get_hdr!(h, IF_RANGE, "if-range") else { return true };
  let val = trim_http_ows(&ir);
  bail_if!(val.is_empty() || val.starts_with("W/") || val.starts_with("w/"), false);
  bail_if!(val.starts_with('"'), val.len() >= 2 && val.ends_with('"') && etag.is_some_and(|e| !e.starts_with("W/") && !e.starts_with("w/") && e == val));
  mtime_to_system_time(mtime_ms).is_some_and(|res_time| httpdate::parse_http_date(val).is_ok_and(|ir_time| res_time == ir_time))
}
