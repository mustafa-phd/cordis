pub mod accept;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub mod compression;
pub mod cookie;
pub mod sse;
use crate::Headers;
use std::borrow::Cow;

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
#[inline]
pub(crate) fn split_quoted<'a>(s: &'a str, delim: u8, mut on_part: impl FnMut(&'a str)) -> bool {
  let (mut start, mut in_quotes, mut escaped) = (0usize, false, false);
  for (i, &b) in s.as_bytes().iter().enumerate() {
    if in_quotes {
      if escaped {
        escaped = false;
      } else if b == b'\\' {
        escaped = true;
      } else if b == b'"' {
        in_quotes = false;
      }
    } else if b == b'"' {
      in_quotes = true;
    } else if b == delim {
      on_part(&s[start..i]);
      start = i + 1;
    }
  }
  if in_quotes {
    return false;
  }
  on_part(&s[start..]);
  true
}
pub(crate) fn unquote_http_string(v: &str) -> Option<Cow<'_, str>> {
  let rest = v.strip_prefix('"')?;
  let mut out: Option<String> = None;
  let mut chars = rest.char_indices();
  while let Some((i, c)) = chars.next() {
    match c {
      '\\' => {
        let (_, esc) = chars.next()?;
        let buf = out.get_or_insert_with(|| {
          let mut s = String::with_capacity(rest.len());
          s.push_str(&rest[..i]);
          s
        });
        buf.push(esc);
      }
      '"' => {
        return chars.next().is_none().then(|| match out {
          Some(s) => Cow::Owned(s),
          None => Cow::Borrowed(&rest[..i]),
        });
      }
      _ => {
        if let Some(buf) = &mut out {
          buf.push(c);
        }
      }
    }
  }
  None
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "static-files", feature = "compression", feature = "ssr")))]
#[inline]
pub(crate) fn has_vary_token(h: &Headers, token: &str) -> bool {
  h.get_all_iter("vary").any(|v| {
    v.split(',').any(|p| {
      let t = trim_http_ows(p);
      t == "*" || t.eq_ignore_ascii_case(token)
    })
  })
}
#[cfg(all(not(target_arch = "wasm32"), any(feature = "static-files", feature = "compression")))]
pub(crate) fn append_vary_accept_encoding(h: &mut Headers) {
  (!has_vary_token(h, "accept-encoding")).then(|| h.append_sanitized("vary", "Accept-Encoding"));
}
#[cfg(all(not(target_arch = "wasm32"), feature = "ssr"))]
pub(crate) fn merge_vary_token(h: &mut Headers, token: &str) {
  if has_vary_token(h, token) {
    return;
  }
  match h.get_joined("vary") {
    Some(existing) if !existing.is_empty() => {
      let mut merged = String::with_capacity(existing.len() + 2 + token.len());
      merged.push_str(&existing);
      merged.push_str(", ");
      merged.push_str(token);
      h.set_sanitized("vary", &merged);
    }
    _ => h.set_sanitized("vary", token),
  }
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreconditionOutcome {
  Proceed,
  NotModified,
  PreconditionFailed,
}
#[inline]
fn is_strong_etag(s: &str) -> bool {
  !s.starts_with("W/") && !s.starts_with("w/") && s.len() >= 2 && s.starts_with('"') && s.ends_with('"')
}
fn matches_etag_list(header: &str, target: &str, strong: bool) -> bool {
  let target = trim_http_ows(target);
  let target_cmp = if strong {
    bail_if!(!is_strong_etag(target), false);
    target
  } else {
    target.strip_prefix("W/").unwrap_or(target)
  };
  let check_tok = |raw: &str| {
    let tok = trim_http_ows(raw);
    if strong {
      is_strong_etag(tok) && tok == target_cmp
    } else {
      let tok = tok.strip_prefix("W/").unwrap_or(tok);
      !tok.is_empty() && tok == target_cmp
    }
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
fn check_not_modified(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>, is_get_or_head: bool) -> Option<PreconditionOutcome> {
  if let Some(inm) = get_hdr!(h, IF_NONE_MATCH, "if-none-match") {
    let t = trim_http_ows(&inm);
    if t == "*" || etag.is_some_and(|e| matches_etag_list(t, e, false)) {
      return Some(if is_get_or_head { PreconditionOutcome::NotModified } else { PreconditionOutcome::PreconditionFailed });
    }
  } else if is_get_or_head
    && let Some(ims) = get_hdr!(h, IF_MODIFIED_SINCE, "if-modified-since")
    && let Some(res_time) = mtime_to_system_time(mtime_ms)
    && httpdate::parse_http_date(trim_http_ows(&ims)).is_ok_and(|ims_time| res_time <= ims_time)
  {
    return Some(PreconditionOutcome::NotModified);
  }
  None
}
pub fn evaluate_preconditions(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>, is_get_or_head: bool) -> PreconditionOutcome {
  if let Some(im) = get_hdr!(h, IF_MATCH, "if-match") {
    let t = trim_http_ows(&im);
    let matched = t == "*" || etag.is_some_and(|e| matches_etag_list(t, e, true));
    if !matched {
      return PreconditionOutcome::PreconditionFailed;
    }
  } else if let Some(ius) = get_hdr!(h, IF_UNMODIFIED_SINCE, "if-unmodified-since")
    && let Some(res_time) = mtime_to_system_time(mtime_ms)
    && httpdate::parse_http_date(trim_http_ows(&ius)).is_ok_and(|ius_time| res_time > ius_time)
  {
    return PreconditionOutcome::PreconditionFailed;
  }
  check_not_modified(h, etag, mtime_ms, is_get_or_head).unwrap_or(PreconditionOutcome::Proceed)
}
pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  matches!(check_not_modified(h, etag, mtime_ms, true), Some(PreconditionOutcome::NotModified))
}
pub fn if_range_matches(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
  let Some(ir) = get_hdr!(h, IF_RANGE, "if-range") else { return true };
  let val = trim_http_ows(&ir);
  bail_if!(val.is_empty() || val.starts_with("W/") || val.starts_with("w/"), false);
  bail_if!(val.starts_with('"'), is_strong_etag(val) && etag.is_some_and(|e| is_strong_etag(e) && e == val));
  mtime_to_system_time(mtime_ms).is_some_and(|res_time| httpdate::parse_http_date(val).is_ok_and(|ir_time| res_time == ir_time))
}
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(not(any(feature = "rate-limit", feature = "static-files")), allow(dead_code))]
#[inline]
pub(crate) fn u64_header_value(n: u64) -> ntex::http::header::HeaderValue {
  ntex::http::header::HeaderValue::from_bytes(cordis_integrity::ascii::fmt_u64(n, &mut [0u8; 20])).unwrap_or_else(|_| ntex::http::header::HeaderValue::from_static("0"))
}
