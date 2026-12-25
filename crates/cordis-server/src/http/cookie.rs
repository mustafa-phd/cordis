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
  #[serde(default)]
  pub expires: Option<u64>,
  pub http_only: bool,
  pub secure: bool,
  pub same_site: Option<SameSite>,
  #[serde(default)]
  pub partitioned: bool,
}
impl Default for CookieOptions {
  fn default() -> Self {
    Self { path: Some("/".into()), domain: None, max_age: None, expires: None, http_only: true, secure: false, same_site: Some(SameSite::Lax), partitioned: false }
  }
}
impl CookieOptions {
  impl_delegators! {
    pub fn new() -> Self => Self::default();
    pub fn with_path(mut self, p: impl Into<String>) -> Self => { self.path = Some(p.into()); self };
    pub fn with_domain(mut self, d: impl Into<String>) -> Self => { self.domain = Some(d.into()); self };
    pub fn with_max_age(mut self, secs: i64) -> Self => { self.max_age = Some(secs); self };
    pub fn with_expires(mut self, unix_secs: u64) -> Self => { self.expires = Some(unix_secs); self };
    pub fn with_http_only(mut self, http_only: bool) -> Self => { self.http_only = http_only; self };
    pub fn with_secure(mut self, secure: bool) -> Self => { self.secure = secure; self };
    pub fn with_same_site(mut self, ss: SameSite) -> Self => { self.same_site = Some(ss); self };
    pub fn with_partitioned(mut self, partitioned: bool) -> Self => { self.partitioned = partitioned; self };
  }
}
pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
  if out.is_empty() && !header.is_empty() {
    let approx = header.as_bytes().iter().filter(|&&b| b == b';').count() + 1;
    out.reserve(approx);
  }
  for (k, v) in header.split(';').filter_map(|p| p.split_once('=')) {
    let n = super::trim_http_ows(k);
    if !n.is_empty() && !out.contains_key(n) {
      out.insert(n.to_owned(), super::trim_http_ows(v).trim_matches('"').to_owned());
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

pub fn format_set_cookie(name: &str, value: &str, opt: &CookieOptions) -> Res<String> {
  let inner = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value);
  let ok_v = inner.bytes().all(|b| COOKIE_VAL_LUT[b as usize]);
  if !cordis_http::is_valid_http_token(name) || !ok_v || ((opt.same_site == Some(SameSite::None) || opt.partitioned) && !opt.secure) {
    return Err(crate::ServerError::internal("invalid cookie"));
  }
  let expires = opt.expires.map(|ts| super::format_http_date(ts).ok_or_else(|| crate::ServerError::internal("invalid cookie attribute"))).transpose()?;
  let extra = opt.domain.as_ref().map_or(0, |d| 9 + d.len()) + opt.path.as_ref().map_or(0, |p| 7 + p.len()) + expires.as_ref().map_or(0, |e| 10 + e.len()) + if opt.partitioned { 13 } else { 0 } + 56;
  let mut out = String::with_capacity(name.len() + 1 + value.len() + extra);
  out.push_str(name);
  out.push('=');
  out.push_str(value);
  if let Some(ma) = opt.max_age {
    out.push_str("; Max-Age=");
    let mut buf = [0u8; 21];
    if let Ok(s) = std::str::from_utf8(crate::fmt_i64(ma, &mut buf)) {
      out.push_str(s);
    }
  }
  if let Some(ref exp) = expires {
    out.push_str("; Expires=");
    out.push_str(exp);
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
  if opt.partitioned {
    out.push_str("; Partitioned");
  }
  Ok(out)
}
