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
pub(crate) fn now_epoch_secs() -> u64 {
  cordis_core::now_epoch_ms() / 1000
}

#[inline]
pub(crate) fn is_cacheable_method(method: &str) -> bool {
  method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

#[inline]
pub(crate) fn is_unsafe_method(method: &str) -> bool {
  !matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
    && !method.eq_ignore_ascii_case("GET")
    && !method.eq_ignore_ascii_case("HEAD")
    && !method.eq_ignore_ascii_case("OPTIONS")
    && !method.eq_ignore_ascii_case("TRACE")
}

#[inline]
pub(crate) fn is_heuristically_cacheable_status(status: u16) -> bool {
  matches!(status, 200 | 203 | 204 | 206 | 300 | 301 | 404 | 405 | 410 | 414 | 501)
}

#[inline]
pub(crate) fn is_event_stream_headers(headers: &HttpHeaders) -> bool {
  headers.get("content-type").and_then(|v| v.split(';').next()).is_some_and(|m| m.trim_ascii().eq_ignore_ascii_case("text/event-stream"))
}

fn parse_delta_seconds(raw: &str) -> Option<u64> {
  let s = raw.trim_ascii();
  if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  Some(s.parse::<u64>().unwrap_or(u64::MAX))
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
      while i < len && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
      }
      let mut arg: Option<&str> = None;
      if i < len && bytes[i] == b'=' {
        i += 1;
        while i < len && matches!(bytes[i], b' ' | b'\t') {
          i += 1;
        }
        if i < len && bytes[i] == b'"' {
          i += 1;
          let v_start = i;
          while i < len && bytes[i] != b'"' {
            if bytes[i] == b'\\' && i + 1 < len {
              i += 2;
            } else {
              i += 1;
            }
          }
          arg = Some(&val[v_start..i]);
          if i < len && bytes[i] == b'"' {
            i += 1;
          }
          while i < len && bytes[i] != b',' {
            i += 1;
          }
        } else {
          let v_start = i;
          while i < len && bytes[i] != b',' {
            i += 1;
          }
          arg = Some(val[v_start..i].trim_ascii());
        }
      } else {
        while i < len && bytes[i] != b',' {
          i += 1;
        }
      }
      if name.eq_ignore_ascii_case("no-store") {
        cc.no_store = true;
      } else if name.eq_ignore_ascii_case("no-cache") {
        cc.no_cache = true;
      } else if name.eq_ignore_ascii_case("must-revalidate") {
        cc.must_revalidate = true;
      } else if name.eq_ignore_ascii_case("public") {
        cc.public = true;
      } else if name.eq_ignore_ascii_case("private") {
        cc.private = true;
      } else if name.eq_ignore_ascii_case("only-if-cached") {
        cc.only_if_cached = true;
      } else if name.eq_ignore_ascii_case("max-age") {
        if let Some(secs) = arg.and_then(parse_delta_seconds) {
          cc.max_age = Some(secs);
        }
      } else if name.eq_ignore_ascii_case("s-maxage") {
        if let Some(secs) = arg.and_then(parse_delta_seconds) {
          cc.s_maxage = Some(secs);
        }
      } else if name.eq_ignore_ascii_case("min-fresh") {
        if let Some(secs) = arg.and_then(parse_delta_seconds) {
          cc.min_fresh = Some(secs);
        }
      } else if name.eq_ignore_ascii_case("max-stale") {
        cc.max_stale = Some(arg.and_then(parse_delta_seconds));
      }
    }
  }
  cc
}

/// Parses `Vary` response headers into normalized lowercase header names.
/// Returns `None` if `Vary: *` is present (uncacheable per RFC 9111 §4.1).
pub(crate) fn parse_vary(headers: &HttpHeaders) -> Option<Vec<String>> {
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

pub(crate) fn extract_vary_values(req_headers: &HttpHeaders, vary_names: &[String]) -> Vec<(String, String)> {
  vary_names.iter().map(|name| (name.clone(), req_headers.get_joined(name).map_or_else(String::new, |v| v.trim_ascii().to_owned()))).collect()
}

pub(crate) fn vary_matches(req_headers: &HttpHeaders, stored_vary: &[(String, String)]) -> bool {
  stored_vary.iter().all(|(name, expected)| match req_headers.get_joined(name) {
    Some(actual) => actual.trim_ascii() == expected.as_str(),
    None => expected.is_empty(),
  })
}

pub(crate) fn parse_http_date_secs(raw: &str) -> Option<u64> {
  let st = httpdate::parse_http_date(raw.trim_ascii()).ok()?;
  st.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

pub(crate) fn compute_freshness_lifetime(resp_headers: &HttpHeaders, resp_cc: &CacheControl, response_time: u64, shared: bool, default_ttl_secs: u64) -> u64 {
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

pub(crate) fn compute_initial_age(resp_headers: &HttpHeaders, request_time: u64, response_time: u64) -> u64 {
  let apparent_age = resp_headers.get("date").and_then(parse_http_date_secs).map_or(0, |d| response_time.saturating_sub(d));
  let age_value = resp_headers.get("age").and_then(parse_delta_seconds).unwrap_or(0);
  let response_delay = response_time.saturating_sub(request_time);
  let corrected_age = age_value.saturating_add(response_delay);
  apparent_age.max(corrected_age)
}

pub(crate) fn can_store_response(req_headers: &HttpHeaders, req_cc: &CacheControl, status: u16, resp_headers: &HttpHeaders, resp_cc: &CacheControl, shared: bool) -> bool {
  bail_if!(req_cc.no_store || resp_cc.no_store, false);
  bail_if!(shared && resp_cc.private, false);
  bail_if!(resp_headers.contains("set-cookie"), false);
  bail_if!(is_event_stream_headers(resp_headers), false);
  bail_if!(parse_vary(resp_headers).is_none(), false);
  if req_headers.contains("authorization") {
    let permitted =
      if shared { resp_cc.public || resp_cc.must_revalidate || resp_cc.s_maxage.is_some() } else { resp_cc.private || resp_cc.public || resp_cc.must_revalidate || resp_cc.s_maxage.is_some() };
    bail_if!(!permitted, false);
  }
  let explicit_freshness = resp_cc.max_age.is_some() || resp_cc.s_maxage.is_some() || resp_headers.contains("expires") || resp_cc.public || resp_cc.private;
  let has_validator = resp_headers.contains("etag") || resp_headers.contains("last-modified");
  is_heuristically_cacheable_status(status) || explicit_freshness || (resp_cc.no_cache && has_validator)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessDecision {
  Fresh,
  Stale,
  MustRevalidate,
}

pub(crate) fn evaluate_freshness(req_cc: &CacheControl, resp_cc: &CacheControl, initial_age: u64, response_time: u64, freshness_lifetime: u64, now: u64) -> (FreshnessDecision, u64) {
  let age = initial_age.saturating_add(now.saturating_sub(response_time));
  if req_cc.no_cache || resp_cc.no_cache {
    return (FreshnessDecision::MustRevalidate, age);
  }
  let mut eff_lifetime = freshness_lifetime;
  if let Some(req_max) = req_cc.max_age {
    eff_lifetime = eff_lifetime.min(req_max);
  }
  if let Some(min_fresh) = req_cc.min_fresh {
    eff_lifetime = eff_lifetime.saturating_sub(min_fresh);
  }
  if age < eff_lifetime {
    return (FreshnessDecision::Fresh, age);
  }
  if !resp_cc.must_revalidate
    && let Some(max_stale) = req_cc.max_stale
  {
    let staleness = age.saturating_sub(eff_lifetime);
    if max_stale.is_none_or(|limit| staleness <= limit) {
      return (FreshnessDecision::Fresh, age);
    }
  }
  let decision = if resp_cc.must_revalidate { FreshnessDecision::MustRevalidate } else { FreshnessDecision::Stale };
  (decision, age)
}

fn is_skip_on_304_merge(name: &str) -> bool {
  matches!(name, "connection" | "keep-alive" | "proxy-authenticate" | "proxy-authorization" | "te" | "trailer" | "transfer-encoding" | "upgrade" | "content-length" | "content-encoding")
    || name.eq_ignore_ascii_case("connection")
    || name.eq_ignore_ascii_case("keep-alive")
    || name.eq_ignore_ascii_case("proxy-authenticate")
    || name.eq_ignore_ascii_case("proxy-authorization")
    || name.eq_ignore_ascii_case("te")
    || name.eq_ignore_ascii_case("trailer")
    || name.eq_ignore_ascii_case("transfer-encoding")
    || name.eq_ignore_ascii_case("upgrade")
    || name.eq_ignore_ascii_case("content-length")
    || name.eq_ignore_ascii_case("content-encoding")
}

/// Merges HTTP 304 Not Modified response headers onto a stored entry's headers per RFC 9111 §3.2.
pub(crate) fn merge_304_headers(stored: &HttpHeaders, resp_304: &HttpHeaders) -> HttpHeaders {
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
