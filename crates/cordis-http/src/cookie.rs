//! Cookie storage trait (`CookieStore`) and in-memory RFC 6265 `CookieJar`.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use url::Url;

pub trait CookieStore: Send + Sync + 'static {
  fn store_response_cookies(&self, url: &Url, set_cookie_headers: &[String]);
  fn cookie_header_for_url(&self, url: &Url) -> Option<String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SameSite {
  Strict,
  Lax,
  None,
}

#[derive(Debug, Clone)]
struct StoredCookie {
  name: String,
  value: String,
  domain: String,
  host_only: bool,
  path: String,
  expires: Option<SystemTime>,
  secure: bool,
  #[allow(dead_code)]
  http_only: bool,
  #[allow(dead_code)]
  same_site: Option<SameSite>,
  created_seq: u64,
}

#[derive(Debug, Default)]
struct JarInner {
  cookies: Vec<StoredCookie>,
  next_seq: u64,
}

#[derive(Clone, Default)]
pub struct CookieJar {
  inner: Arc<RwLock<JarInner>>,
}

impl fmt::Debug for CookieJar {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let count = self.inner.read().map_or(0, |g| g.cookies.len());
    f.debug_struct("CookieJar").field("count", &count).finish()
  }
}

fn current_time() -> Option<SystemTime> {
  #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
  {
    Some(SystemTime::now())
  }
  #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
  {
    None
  }
}

fn is_ip_host(host: &str) -> bool {
  host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
}

fn domain_matches(host: &str, domain: &str) -> bool {
  if host == domain {
    return true;
  }
  !is_ip_host(host) && host.len() > domain.len() && host.ends_with(domain) && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn default_path(url: &Url) -> String {
  let path = url.path();
  if !path.starts_with('/') {
    return "/".to_owned();
  }
  match path.rfind('/') {
    Some(0) | None => "/".to_owned(),
    Some(idx) => path[..idx].to_owned(),
  }
}

fn path_matches(req_path: &str, cookie_path: &str) -> bool {
  if req_path == cookie_path {
    return true;
  }
  req_path.starts_with(cookie_path) && (cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/'))
}

fn parse_expires(val: &str) -> Option<SystemTime> {
  httpdate::parse_http_date(val).ok().or_else(|| val.contains('-').then(|| httpdate::parse_http_date(&val.replace('-', " ")).ok()).flatten())
}

impl CookieJar {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn add_cookie_str(&self, cookie: &str, url: &Url) {
    self.store_response_cookies(url, &[cookie.to_owned()]);
  }

  pub fn clear(&self) {
    if let Ok(mut guard) = self.inner.write() {
      guard.cookies.clear();
    }
  }

  pub fn len(&self) -> usize {
    let now = current_time();
    self.inner.read().map_or(0, |g| g.cookies.iter().filter(|c| !is_expired(c, now)).count())
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
}

fn is_expired(cookie: &StoredCookie, now: Option<SystemTime>) -> bool {
  match (cookie.expires, now) {
    (Some(exp), Some(n)) => exp <= n,
    _ => false,
  }
}

fn parse_set_cookie(raw: &str, url: &Url, now: Option<SystemTime>) -> Option<(StoredCookie, bool)> {
  let req_host = url.host_str()?.to_ascii_lowercase();
  let mut parts = raw.split(';');
  let (name_raw, val_raw) = parts.next()?.split_once('=')?;
  let name = name_raw.trim();
  if name.is_empty() {
    return None;
  }
  let value = val_raw.trim().to_owned();

  let mut attr_domain: Option<String> = None;
  let mut attr_path: Option<String> = None;
  let mut max_age: Option<i64> = None;
  let mut expires_at: Option<SystemTime> = None;
  let mut secure = false;
  let mut http_only = false;
  let mut same_site = None;

  for attr in parts {
    let attr = attr.trim();
    if attr.is_empty() {
      continue;
    }
    let (k, v) = attr.split_once('=').map_or((attr, ""), |(k, v)| (k.trim(), v.trim()));
    if k.eq_ignore_ascii_case("domain") {
      let norm = v.trim_start_matches('.').to_ascii_lowercase();
      if !norm.is_empty() {
        attr_domain = Some(norm);
      }
    } else if k.eq_ignore_ascii_case("path") {
      if v.starts_with('/') {
        attr_path = Some(v.to_owned());
      }
    } else if k.eq_ignore_ascii_case("max-age") {
      if let Ok(secs) = v.parse::<i64>() {
        max_age = Some(secs);
      }
    } else if k.eq_ignore_ascii_case("expires") {
      if let Some(ts) = parse_expires(v) {
        expires_at = Some(ts);
      }
    } else if k.eq_ignore_ascii_case("secure") {
      secure = true;
    } else if k.eq_ignore_ascii_case("httponly") {
      http_only = true;
    } else if k.eq_ignore_ascii_case("samesite") {
      same_site = if v.eq_ignore_ascii_case("strict") {
        Some(SameSite::Strict)
      } else if v.eq_ignore_ascii_case("lax") {
        Some(SameSite::Lax)
      } else if v.eq_ignore_ascii_case("none") {
        Some(SameSite::None)
      } else {
        None
      };
    }
  }

  let (domain, host_only) = if let Some(d) = attr_domain {
    if is_ip_host(&req_host) || is_ip_host(&d) || !domain_matches(&req_host, &d) {
      return None;
    }
    (d, false)
  } else {
    (req_host, true)
  };

  let path = attr_path.unwrap_or_else(|| default_path(url));
  let (expires, expired_now) = match max_age {
    Some(secs) if secs <= 0 => (Some(SystemTime::UNIX_EPOCH), true),
    Some(secs) => (now.and_then(|n| n.checked_add(Duration::from_secs(secs as u64))), false),
    None => {
      let expired = match (expires_at, now) {
        (Some(exp), Some(n)) => exp <= n,
        _ => false,
      };
      (expires_at, expired)
    }
  };

  Some((StoredCookie { name: name.to_owned(), value, domain, host_only, path, expires, secure, http_only, same_site, created_seq: 0 }, expired_now))
}

impl CookieStore for CookieJar {
  fn store_response_cookies(&self, url: &Url, set_cookie_headers: &[String]) {
    let now = current_time();
    let Ok(mut guard) = self.inner.write() else {
      return;
    };
    for raw in set_cookie_headers {
      let Some((mut cookie, expired_now)) = parse_set_cookie(raw, url, now) else {
        continue;
      };
      let existing_idx = guard.cookies.iter().position(|c| c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path);
      if expired_now {
        if let Some(idx) = existing_idx {
          guard.cookies.swap_remove(idx);
        }
        continue;
      }
      if let Some(idx) = existing_idx {
        cookie.created_seq = guard.cookies[idx].created_seq;
        guard.cookies[idx] = cookie;
      } else {
        cookie.created_seq = guard.next_seq;
        guard.next_seq = guard.next_seq.wrapping_add(1);
        guard.cookies.push(cookie);
      }
    }
  }

  fn cookie_header_for_url(&self, url: &Url) -> Option<String> {
    let req_host = url.host_str()?.to_ascii_lowercase();
    let req_path = url.path();
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let now = current_time();

    let mut guard = self.inner.write().ok()?;
    guard.cookies.retain(|c| !is_expired(c, now));

    let mut matched: Vec<&StoredCookie> =
      guard.cookies.iter().filter(|c| (!c.secure || is_https) && (if c.host_only { req_host == c.domain } else { domain_matches(&req_host, &c.domain) }) && path_matches(req_path, &c.path)).collect();

    if matched.is_empty() {
      return None;
    }

    matched.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then_with(|| a.created_seq.cmp(&b.created_seq)));

    let mut out = String::new();
    for (i, c) in matched.iter().enumerate() {
      if i > 0 {
        out.push_str("; ");
      }
      out.push_str(&c.name);
      out.push('=');
      out.push_str(&c.value);
    }
    Some(out)
  }
}
