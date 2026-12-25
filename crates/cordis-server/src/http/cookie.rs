use crate::Res;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSite {
  Strict,
  Lax,
  None,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieOptions {
  pub path: Option<String>,
  pub domain: Option<String>,
  pub max_age: Option<i64>,
  pub http_only: bool,
  pub secure: bool,
  pub same_site: Option<SameSite>,
}
impl Default for CookieOptions {
  fn default() -> Self {
    Self { path: Some("/".into()), domain: None, max_age: None, http_only: true, secure: false, same_site: Some(SameSite::Lax) }
  }
}
impl CookieOptions {
  impl_delegators! {
    pub fn new() -> Self => Self::default();
    pub fn with_path(mut self, p: impl Into<String>) -> Self => { self.path = Some(p.into()); self };
    pub fn with_domain(mut self, d: impl Into<String>) -> Self => { self.domain = Some(d.into()); self };
    pub fn with_max_age(mut self, secs: i64) -> Self => { self.max_age = Some(secs); self };
    pub fn with_http_only(mut self, http_only: bool) -> Self => { self.http_only = http_only; self };
    pub fn with_secure(mut self, secure: bool) -> Self => { self.secure = secure; self };
    pub fn with_same_site(mut self, ss: SameSite) -> Self => { self.same_site = Some(ss); self };
  }
}
pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
  for (k, v) in header.split(';').filter_map(|p| p.split_once('=')) {
    let n = k.trim();
    if !n.is_empty() && !out.contains_key(n) {
      out.insert(n.to_owned(), v.trim().trim_matches('"').to_owned());
    }
  }
}
const COOKIE_VAL_LUT: [bool; 256] = {
  let mut t = [false; 256];
  let mut b = 0usize;
  while b < 256 {
    t[b] = matches!(b as u8, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E);
    b += 1;
  }
  t
};

#[inline]
fn push_i64(out: &mut String, n: i64) {
  let mut buf = [0u8; 20];
  let mut idx = buf.len();
  let neg = n < 0;
  let mut v = n.unsigned_abs();
  if v == 0 {
    idx -= 1;
    buf[idx] = b'0';
  } else {
    while v > 0 {
      idx -= 1;
      buf[idx] = b'0' + (v % 10) as u8;
      v /= 10;
    }
  }
  if neg {
    out.push('-');
  }
  if let Ok(s) = std::str::from_utf8(&buf[idx..]) {
    out.push_str(s);
  }
}

pub fn format_set_cookie(name: &str, value: &str, opt: &CookieOptions) -> Res<String> {
  let inner = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value);
  let ok_v = inner.bytes().all(|b| COOKIE_VAL_LUT[b as usize]);
  if !cordis_http::is_valid_http_token(name) || !ok_v || (opt.same_site == Some(SameSite::None) && !opt.secure) {
    return Err(crate::ServerError::internal("invalid cookie"));
  }
  let mut out = String::with_capacity(name.len() + value.len() + 64);
  out.push_str(name);
  out.push('=');
  out.push_str(value);
  if let Some(ma) = opt.max_age {
    out.push_str("; Max-Age=");
    push_i64(&mut out, ma);
  }
  if let Some(ref v) = opt.domain {
    if v.is_empty() || !v.bytes().all(|b| (0x20..=0x7E).contains(&b) && b != b';') {
      return Err(crate::ServerError::internal("invalid cookie attribute"));
    }
    out.push_str("; Domain=");
    out.push_str(v);
  }
  if let Some(ref v) = opt.path {
    if v.is_empty() || !v.bytes().all(|b| (0x20..=0x7E).contains(&b) && b != b';') {
      return Err(crate::ServerError::internal("invalid cookie attribute"));
    }
    out.push_str("; Path=");
    out.push_str(v);
  }
  if opt.http_only {
    out.push_str("; HttpOnly");
  }
  if opt.secure {
    out.push_str("; Secure");
  }
  if let Some(ss) = opt.same_site {
    out.push_str(match ss {
      SameSite::Strict => "; SameSite=Strict",
      SameSite::Lax => "; SameSite=Lax",
      SameSite::None => "; SameSite=None",
    });
  }
  Ok(out)
}
