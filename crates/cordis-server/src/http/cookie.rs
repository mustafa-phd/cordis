use crate::{Headers, Res};
use cordis_integrity::symmetric_key::{SYMMETRIC_KEY_LEN, SymmetricKey, SymmetricKeyRing};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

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
macro_rules! cookie_opt_setters {
  (some: $($fn:ident($arg:ident: $ty:ty) => $field:ident = $val:expr);* $(;)?) => { $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$field = Some($val); self })* };
  (val: $($fn:ident($arg:ident: $ty:ty) => $field:ident);* $(;)?) => { $(pub fn $fn(mut self, $arg: $ty) -> Self { self.$field = $arg; self })* };
}
impl CookieOptions {
  pub fn new() -> Self {
    Self::default()
  }
  cookie_opt_setters!(
    some:
      with_path(p: impl Into<String>) => path = p.into();
      with_domain(d: impl Into<String>) => domain = d.into();
      with_max_age(secs: i64) => max_age = secs;
      with_expires(unix_secs: u64) => expires = unix_secs;
      with_same_site(ss: SameSite) => same_site = ss
  );
  cookie_opt_setters!(val: with_http_only(http_only: bool) => http_only; with_secure(secure: bool) => secure; with_partitioned(partitioned: bool) => partitioned);
}
#[inline]
fn unquote_cookie_value(v: &str) -> &str {
  let trimmed = super::trim_http_ows(v);
  trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(trimmed)
}
#[inline]
pub(crate) fn find_cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
  header.split(';').find_map(|p| {
    let (k, v) = p.split_once('=')?;
    (super::trim_http_ows(k) == name).then(|| unquote_cookie_value(v))
  })
}
pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
  (out.is_empty() && !header.is_empty()).then(|| out.reserve(header.as_bytes().iter().filter(|&&b| b == b';').count() + 1));
  for (k, v) in header.split(';').filter_map(|p| p.split_once('=')) {
    let n = super::trim_http_ows(k);
    (!n.is_empty() && !out.contains_key(n)).then(|| out.insert(n.to_owned(), unquote_cookie_value(v).to_owned()));
  }
}
pub type CookieKey = SymmetricKey;
pub type CookieKeyRing = SymmetricKeyRing;
#[inline]
pub fn sign_cookie_value(name: &str, value: &str, ring: &CookieKeyRing) -> String {
  let mac = compute_cookie_mac(ring.primary(), name, value);
  let mut out = String::with_capacity(value.len() + 1 + SYMMETRIC_KEY_LEN * 2);
  out.push_str(value);
  out.push('.');
  out.push_str(&cordis_integrity::encode_hex_lower(&mac));
  out
}
#[inline]
pub fn verify_cookie_value<'a>(name: &str, signed: &'a str, ring: &CookieKeyRing) -> Option<VerifiedCookie<'a>> {
  let (value, hex_tag) = signed.rsplit_once('.')?;
  let tag: [u8; SYMMETRIC_KEY_LEN] = cordis_integrity::decode_hex_array(hex_tag).ok()?;
  ring.verify_with(|k| cordis_integrity::constant_time_eq_32(&compute_cookie_mac(k, name, value), &tag)).map(|rotated| VerifiedCookie { value, rotated })
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedCookie<'a> {
  pub value: &'a str,
  pub rotated: bool,
}
const SIGNED_COOKIE_DOMAIN: &[u8] = b"cordis-server:signed-cookie:v2\0";
#[inline]
fn compute_cookie_mac(key: &CookieKey, name: &str, value: &str) -> [u8; SYMMETRIC_KEY_LEN] {
  let (nb, vb, mut hasher) = (name.as_bytes(), value.as_bytes(), key.keyed_hasher());
  if SIGNED_COOKIE_DOMAIN.len() + 16 + nb.len() + vb.len() <= 256 {
    let (mut buf, mut pos) = ([0u8; 256], 0);
    for chunk in [SIGNED_COOKIE_DOMAIN, &(nb.len() as u64).to_le_bytes(), nb, &(vb.len() as u64).to_le_bytes(), vb] {
      buf[pos..pos + chunk.len()].copy_from_slice(chunk);
      pos += chunk.len();
    }
    hasher.update(&buf[..pos]);
  } else {
    hasher.update(SIGNED_COOKIE_DOMAIN).update_len_prefixed(nb).update_len_prefixed(vb);
  }
  *hasher.finalize().as_bytes()
}
const COOKIE_LUT: [u8; 256] = {
  let (mut t, mut i) = ([0u8; 256], 0);
  while i < 256 {
    let b = i as u8;
    t[i] = (!matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)) as u8 | (((b < 0x20 || b > 0x7E || b == b';') as u8) << 1);
    i += 1;
  }
  t
};
#[inline]
pub fn format_set_cookie(name: &str, value: &str, opt: &CookieOptions) -> Res<String> {
  let inner = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value);
  ensure!(
    cordis_http::is_valid_http_token(name) && (super::scan_lut_or(inner.as_bytes(), &COOKIE_LUT) & 1) == 0 && !((opt.same_site == Some(SameSite::None) || opt.partitioned) && !opt.secure),
    crate::ServerError::internal("invalid cookie")
  );
  let expires = opt.expires.map(|ts| super::format_http_date_buf(ts).ok_or_else(|| crate::ServerError::internal("invalid cookie attribute"))).transpose()?;
  let extra = opt.domain.as_ref().map_or(0, |d| 9 + d.len()) + opt.path.as_ref().map_or(0, |p| 7 + p.len()) + usize::from(expires.is_some()) * 39 + 69;
  let mut out = String::with_capacity(name.len() + 1 + value.len() + extra);
  out.push_str(name);
  out.push('=');
  out.push_str(value);
  if let Some(ma) = opt.max_age {
    out.push_str("; Max-Age=");
    out.push_str(std::str::from_utf8(cordis_integrity::ascii::fmt_i64(ma, &mut [0u8; 21])).unwrap_or("0"));
  }
  if let Some(s) = expires.as_ref().and_then(|e| std::str::from_utf8(e).ok()) {
    out.push_str("; Expires=");
    out.push_str(s);
  }
  for (pfx, attr) in [("; Domain=", &opt.domain), ("; Path=", &opt.path)] {
    if let Some(val) = attr {
      ensure!(!val.is_empty() && (super::scan_lut_or(val.as_bytes(), &COOKIE_LUT) & 2) == 0, crate::ServerError::internal("invalid cookie attribute"));
      out.push_str(pfx);
      out.push_str(val);
    }
  }
  opt.http_only.then(|| out.push_str("; HttpOnly"));
  opt.secure.then(|| out.push_str("; Secure"));
  if let Some(ss) = opt.same_site {
    out.push_str(match ss {
      SameSite::Strict => "; SameSite=Strict",
      SameSite::Lax => "; SameSite=Lax",
      SameSite::None => "; SameSite=None",
    });
  }
  opt.partitioned.then(|| out.push_str("; Partitioned"));
  Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CookieMutation {
  name: String,
  value: String,
  options: CookieOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CookieJar {
  cookies: HashMap<String, String>,
  pending: Vec<CookieMutation>,
}

impl CookieJar {
  #[inline]
  pub fn new() -> Self {
    Self::default()
  }

  #[inline]
  pub(crate) fn from_cookies(cookies: HashMap<String, String>) -> Self {
    Self { cookies, pending: Vec::new() }
  }

  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.cookies.get(name).map(String::as_str)
  }

  #[inline]
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.cookies.iter().map(|(k, v)| (k.as_str(), v.as_str()))
  }

  pub fn add(mut self, name: impl Into<String>, value: impl Into<String>, options: CookieOptions) -> Self {
    let (name, value) = (name.into(), value.into());
    self.cookies.insert(name.clone(), value.clone());
    self.pending.push(CookieMutation { name, value, options });
    self
  }

  pub fn remove(mut self, name: impl Into<String>, options: CookieOptions) -> Self {
    let name = name.into();
    self.cookies.remove(&name);
    self.pending.push(CookieMutation { name, value: String::new(), options: CookieOptions { max_age: Some(0), expires: Some(0), ..options } });
    self
  }

  pub(crate) fn apply_to_headers(&self, headers: &mut Headers) -> Res<()> {
    bail_if!(self.pending.is_empty(), Ok(()));
    let formatted: Vec<String> = self.pending.iter().map(|m| format_set_cookie(&m.name, &m.value, &m.options)).collect::<Res<_>>()?;
    for value in formatted {
      headers.append_sanitized("set-cookie", &value);
    }
    Ok(())
  }
}

#[derive(Debug, Clone)]
pub struct SignedCookieJar {
  jar: CookieJar,
  ring: Arc<CookieKeyRing>,
}

impl SignedCookieJar {
  #[inline]
  pub fn from_jar(jar: CookieJar, ring: Arc<CookieKeyRing>) -> Self {
    Self { jar, ring }
  }

  #[inline]
  pub fn get_verified(&self, name: &str) -> Option<VerifiedCookie<'_>> {
    verify_cookie_value(name, self.jar.get(name)?, &self.ring)
  }

  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.get_verified(name).map(|v| v.value)
  }

  pub fn add(mut self, name: impl Into<String>, value: impl Into<String>, options: CookieOptions) -> Self {
    let (name, value) = (name.into(), value.into());
    let signed = sign_cookie_value(&name, &value, &self.ring);
    self.jar = self.jar.add(name, signed, options);
    self
  }

  pub fn remove(mut self, name: impl Into<String>, options: CookieOptions) -> Self {
    self.jar = self.jar.remove(name, options);
    self
  }

  #[inline]
  pub(crate) fn into_jar(self) -> CookieJar {
    self.jar
  }
}
