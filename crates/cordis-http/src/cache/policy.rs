use crate::headers::HttpHeaders;
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheControl {
  pub no_store: bool,
  pub no_cache: bool,
  pub must_revalidate: bool,
  pub public: bool,
  pub private: bool,
  pub only_if_cached: bool,
  pub max_age: Option<u64>,
  pub s_maxage: Option<u64>,
  pub max_stale: Option<Option<u64>>,
  pub min_fresh: Option<u64>,
}

#[inline]
pub(super) fn now_epoch_secs() -> u64 {
  cordis_core::now_epoch_ms() / 1000
}

#[inline]
pub(super) fn is_cacheable_method(method: &str) -> bool {
  method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

#[inline]
pub(super) fn is_unsafe_method(method: &str) -> bool {
  const SAFE: &[&str] = &["GET", "HEAD", "OPTIONS", "TRACE"];
  !SAFE.iter().any(|s| method.eq_ignore_ascii_case(s))
}

#[inline]
fn is_heuristically_cacheable_status(status: u16) -> bool {
  matches!(status, 200 | 203 | 204 | 300 | 301 | 404 | 405 | 410 | 414 | 501)
}

fn parse_delta_seconds(raw: &str) -> Option<u64> {
  let s = raw.trim_ascii();
  if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  Some(s.parse::<u64>().unwrap_or(u64::MAX))
}

#[inline]
fn skip_ows(bytes: &[u8], i: &mut usize) {
  while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
    *i += 1;
  }
}

#[inline]
fn skip_to_comma(bytes: &[u8], i: &mut usize) {
  while *i < bytes.len() && bytes[*i] != b',' {
    *i += 1;
  }
}

/// Zero-regex ASCII scanner for RFC 9111 `Cache-Control` directives.
pub fn parse_cache_control(headers: &HttpHeaders) -> CacheControl {
  let mut cc = CacheControl::default();
  for val in headers.get_all_iter("cache-control") {
    let bytes = val.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
      while i < len && matches!(bytes[i], b' ' | b'\t' | b',') {
        i += 1;
      }
      if i >= len {
        break;
      }
      let name_start = i;
      while i < len && !matches!(bytes[i], b'=' | b',' | b' ' | b'\t') {
        i += 1;
      }
      let name = &val[name_start..i];
      skip_ows(bytes, &mut i);
      let mut arg: Option<&str> = None;
      if i < len && bytes[i] == b'=' {
        i += 1;
        skip_ows(bytes, &mut i);
        if i < len && bytes[i] == b'"' {
          i += 1;
          let v_start = i;
          while i < len && bytes[i] != b'"' {
            i += if bytes[i] == b'\\' && i + 1 < len { 2 } else { 1 };
          }
          arg = Some(&val[v_start..i]);
          if i < len && bytes[i] == b'"' {
            i += 1;
          }
          skip_to_comma(bytes, &mut i);
        } else {
          let v_start = i;
          skip_to_comma(bytes, &mut i);
          arg = Some(val[v_start..i].trim_ascii());
        }
      } else {
        skip_to_comma(bytes, &mut i);
      }
      if name.len() <= 16 {
        let mut lower = [0u8; 16];
        for (dst, &b) in lower.iter_mut().zip(name.as_bytes()) {
          *dst = b.to_ascii_lowercase();
        }
        match &lower[..name.len()] {
          b"no-store" => cc.no_store = true,
          b"no-cache" => cc.no_cache = true,
          b"must-revalidate" => cc.must_revalidate = true,
          b"public" => cc.public = true,
          b"private" => cc.private = true,
          b"only-if-cached" => cc.only_if_cached = true,
          b"max-age" => {
            if let Some(secs) = arg.and_then(parse_delta_seconds) {
              cc.max_age = Some(secs);
            }
          }
          b"s-maxage" => {
            if let Some(secs) = arg.and_then(parse_delta_seconds) {
              cc.s_maxage = Some(secs);
            }
          }
          b"min-fresh" => {
            if let Some(secs) = arg.and_then(parse_delta_seconds) {
              cc.min_fresh = Some(secs);
            }
          }
          b"max-stale" => match arg {
            None => cc.max_stale = Some(None),
            Some(v) => {
              if let Some(secs) = parse_delta_seconds(v) {
                cc.max_stale = Some(Some(secs));
              }
            }
          },
          _ => {}
        }
      }
    }
  }
  cc
}

/// Returns `true` if any `Vary` header contains `*`.
pub(super) fn has_vary_star(headers: &HttpHeaders) -> bool {
  headers.get_all_iter("vary").any(|val| val.split(',').any(|part| part.trim_ascii() == "*"))
}

/// Parses `Vary` response headers into normalized lowercase header names.
/// Returns `None` if `Vary: *` is present (uncacheable per RFC 9111 §4.1).
fn parse_vary(headers: &HttpHeaders) -> Option<Vec<String>> {
  let mut names = Vec::new();
  for val in headers.get_all_iter("vary") {
    for part in val.split(',') {
      let t = part.trim_ascii();
      if t.is_empty() {
        continue;
      }
      if t == "*" {
        return None;
      }
      let lower = t.to_ascii_lowercase();
      if !names.contains(&lower) {
        names.push(lower);
      }
    }
  }
  names.sort();
  Some(names)
}

pub(super) fn extract_vary_values(req_headers: &HttpHeaders, vary_names: &[String]) -> Vec<(String, String)> {
  vary_names.iter().map(|name| (name.clone(), req_headers.get_joined(name).map_or_else(String::new, |v| v.trim_ascii().to_owned()))).collect()
}

pub(super) fn vary_matches(req_headers: &HttpHeaders, stored_vary: &[(String, String)]) -> bool {
  stored_vary.iter().all(|(name, expected)| match req_headers.get_joined(name) {
    Some(actual) => actual.trim_ascii() == expected.as_str(),
    None => expected.is_empty(),
  })
}

fn parse_http_date_secs(raw: &str) -> Option<u64> {
  let st = httpdate::parse_http_date(raw.trim_ascii()).ok()?;
  st.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

pub(super) fn compute_freshness_lifetime(resp_headers: &HttpHeaders, resp_cc: &CacheControl, response_time: u64, shared: bool, default_ttl_secs: u64) -> u64 {
  if shared && let Some(s) = resp_cc.s_maxage {
    return s;
  }
  if let Some(m) = resp_cc.max_age {
    return m;
  }
  if let Some(exp_raw) = resp_headers.get("expires") {
    let Some(exp_secs) = parse_http_date_secs(exp_raw) else {
      return 0;
    };
    let date_secs = resp_headers.get("date").and_then(parse_http_date_secs).unwrap_or(response_time);
    return exp_secs.saturating_sub(date_secs);
  }
  default_ttl_secs
}

pub(super) fn compute_initial_age(resp_headers: &HttpHeaders, request_time: u64, response_time: u64) -> u64 {
  let apparent_age = resp_headers.get("date").and_then(parse_http_date_secs).map_or(0, |d| response_time.saturating_sub(d));
  let age_value = resp_headers.get("age").and_then(parse_delta_seconds).unwrap_or(0);
  let response_delay = response_time.saturating_sub(request_time);
  let corrected_age = age_value.saturating_add(response_delay);
  apparent_age.max(corrected_age)
}

pub(super) fn credential_fingerprint(key: &[u8; 32], headers: &HttpHeaders) -> Option<[u8; 32]> {
  let has_auth = headers.contains("authorization");
  let has_cookie = headers.contains("cookie");
  if !has_auth && !has_cookie {
    return None;
  }
  let mut h = cordis_integrity::Blake3Hasher::new_keyed(key);
  h.update(&[u8::from(has_auth), u8::from(has_cookie)]);
  for v in headers.get_all_iter("authorization") {
    h.update(&[1]).update_len_prefixed(v.trim_ascii().as_bytes());
  }
  h.update(&[0]);
  for v in headers.get_all_iter("cookie") {
    for part in v.split(';') {
      let p = part.trim_ascii();
      if !p.is_empty() {
        h.update(&[1]).update_len_prefixed(p.as_bytes());
      }
    }
  }
  h.update(&[0]);
  Some(*h.finalize().as_bytes())
}

#[inline]
pub(super) fn credential_fingerprints_match(a: Option<[u8; 32]>, b: Option<[u8; 32]>) -> bool {
  match (a, b) {
    (None, None) => true,
    (Some(x), Some(y)) => cordis_integrity::constant_time_eq_32(&x, &y),
    _ => false,
  }
}

pub(super) fn can_store_response(req_headers: &HttpHeaders, req_cc: &CacheControl, status: u16, resp_headers: &HttpHeaders, resp_cc: &CacheControl, shared: bool) -> Option<Vec<String>> {
  bail_if!(status == 206 || status == 304, None);
  bail_if!(req_headers.contains("range") || resp_headers.contains("content-range"), None);
  bail_if!(req_cc.no_store || resp_cc.no_store, None);
  bail_if!(shared && resp_cc.private, None);
  bail_if!(resp_headers.contains("set-cookie"), None);
  bail_if!(crate::headers::is_event_stream_content_type(resp_headers), None);
  if shared && req_headers.contains("cookie") {
    bail_if!(!(resp_cc.public || resp_cc.s_maxage.is_some()), None);
  }
  if req_headers.contains("authorization") {
    let permitted =
      if shared { resp_cc.public || resp_cc.must_revalidate || resp_cc.s_maxage.is_some() } else { resp_cc.private || resp_cc.public || resp_cc.must_revalidate || resp_cc.s_maxage.is_some() };
    bail_if!(!permitted, None);
  }
  let explicit_freshness = resp_cc.max_age.is_some() || resp_cc.s_maxage.is_some() || resp_headers.contains("expires") || resp_cc.public || resp_cc.private;
  let has_validator = resp_headers.contains("etag") || resp_headers.contains("last-modified");
  bail_if!(!(is_heuristically_cacheable_status(status) || explicit_freshness || (resp_cc.no_cache && has_validator)), None);
  parse_vary(resp_headers)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessDecision {
  Fresh,
  Stale,
  MustRevalidate,
}

pub(super) fn evaluate_freshness(req_cc: &CacheControl, resp_cc: &CacheControl, initial_age: u64, response_time: u64, freshness_lifetime: u64, now: u64) -> (FreshnessDecision, u64) {
  let age = initial_age.saturating_add(now.saturating_sub(response_time));
  if req_cc.no_cache || resp_cc.no_cache {
    return (FreshnessDecision::MustRevalidate, age);
  }
  let violates_req_max_age = req_cc.max_age.is_some_and(|req_max| age >= req_max);
  let fails_min_fresh = req_cc.min_fresh.is_some_and(|min_fresh| age >= freshness_lifetime.saturating_sub(min_fresh));
  if !violates_req_max_age && !fails_min_fresh {
    if age < freshness_lifetime {
      return (FreshnessDecision::Fresh, age);
    }
    if !resp_cc.must_revalidate
      && let Some(max_stale) = req_cc.max_stale
    {
      let staleness = age.saturating_sub(freshness_lifetime);
      if max_stale.is_none_or(|limit| staleness <= limit) {
        return (FreshnessDecision::Fresh, age);
      }
    }
  }
  let decision = if resp_cc.must_revalidate { FreshnessDecision::MustRevalidate } else { FreshnessDecision::Stale };
  (decision, age)
}

fn is_skip_on_304_merge(name: &str) -> bool {
  const SKIP: &[&str] = &["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length", "content-encoding"];
  SKIP.contains(&name)
}

/// Merges HTTP 304 Not Modified response headers onto a stored entry's headers per RFC 9111 §3.2.
pub(super) fn merge_304_headers(stored: &HttpHeaders, resp_304: &HttpHeaders) -> HttpHeaders {
  let mut merged = stored.clone();
  let mut replaced = Vec::new();
  for (k, v) in resp_304.iter() {
    if is_skip_on_304_merge(k) {
      continue;
    }
    if replaced.iter().any(|prev: &&str| prev.eq_ignore_ascii_case(k)) {
      merged.append_str(k, v);
    } else {
      merged.set_str(k, v);
      replaced.push(k);
    }
  }
  merged
}
