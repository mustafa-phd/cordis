use crate::Res;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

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
  cookie_opt_setters!(some: with_path(p: impl Into<String>) => path = p.into(); with_domain(d: impl Into<String>) => domain = d.into(); with_max_age(secs: i64) => max_age = secs; with_expires(unix_secs: u64) => expires = unix_secs; with_same_site(ss: SameSite) => same_site = ss);
  cookie_opt_setters!(val: with_http_only(http_only: bool) => http_only; with_secure(secure: bool) => secure; with_partitioned(partitioned: bool) => partitioned);
}
#[inline]
pub(crate) fn find_cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
  header.split(';').find_map(|p| {
    let (k, v) = p.split_once('=')?;
    (super::trim_http_ows(k) == name).then(|| super::trim_http_ows(v).trim_matches('"'))
  })
}
pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
  if out.is_empty() && !header.is_empty() {
    out.reserve(header.as_bytes().iter().filter(|&&b| b == b';').count() + 1);
  }
  for (k, v) in header.split(';').filter_map(|p| p.split_once('=')) {
    let n = super::trim_http_ows(k);
    if !n.is_empty() && !out.contains_key(n) {
      out.insert(n.to_owned(), super::trim_http_ows(v).trim_matches('"').to_owned());
    }
  }
}
pub fn sign_cookie_value(name: &str, value: &str, ring: &CookieKeyRing) -> String {
  let (mac, mut hex_buf) = (compute_cookie_mac(&ring.primary, name, value), [0u8; 64]);
  for (i, &b) in mac.iter().enumerate() {
    (hex_buf[i * 2], hex_buf[i * 2 + 1]) = (cordis_integrity::HEX_LOWER[(b >> 4) as usize], cordis_integrity::HEX_LOWER[(b & 0xf) as usize]);
  }
  let mut out = String::with_capacity(value.len() + 65);
  out.push_str(value);
  out.push('.');
  out.push_str(std::str::from_utf8(&hex_buf).unwrap_or(""));
  out
}
pub fn verify_cookie_value<'a>(name: &str, signed: &'a str, ring: &CookieKeyRing) -> Option<VerifiedCookie<'a>> {
  let (value, hex_tag) = signed.rsplit_once('.')?;
  let tag: [u8; 32] = cordis_integrity::decode_hex_array(hex_tag).ok()?;
  if cordis_integrity::constant_time_eq_32(&compute_cookie_mac(&ring.primary, name, value), &tag) {
    return Some(VerifiedCookie { value, rotated: false });
  }
  ring.fallbacks.iter().find(|k| cordis_integrity::constant_time_eq_32(&compute_cookie_mac(k, name, value), &tag)).map(|_| VerifiedCookie { value, rotated: true })
}
#[derive(Clone, PartialEq, Eq)]
pub struct CookieKey([u8; 32]);
impl std::fmt::Debug for CookieKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_tuple("CookieKey").field(&"[REDACTED]").finish()
  }
}
impl CookieKey {
  pub const fn from_bytes(bytes: [u8; 32]) -> Self {
    Self(bytes)
  }
  pub fn from_secret(secret: &[u8]) -> Self {
    Self(*cordis_integrity::blake3_hash(secret).as_bytes())
  }
}
impl Zeroize for CookieKey {
  fn zeroize(&mut self) {
    self.0.zeroize();
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
  }
}
impl ZeroizeOnDrop for CookieKey {}
impl Drop for CookieKey {
  fn drop(&mut self) {
    self.zeroize();
  }
}
#[derive(Clone, PartialEq, Eq)]
pub struct CookieKeyRing {
  primary: CookieKey,
  fallbacks: Vec<CookieKey>,
}
impl std::fmt::Debug for CookieKeyRing {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("CookieKeyRing").field("primary", &self.primary).field("fallbacks", &self.fallbacks.len()).finish()
  }
}
impl CookieKeyRing {
  pub fn new(primary: CookieKey) -> Self {
    Self { primary, fallbacks: Vec::new() }
  }
  pub fn with_fallback(mut self, key: CookieKey) -> Self {
    self.fallbacks.push(key);
    self
  }
  pub fn with_fallbacks(mut self, keys: impl IntoIterator<Item = CookieKey>) -> Self {
    self.fallbacks.extend(keys);
    self
  }
  pub fn primary(&self) -> &CookieKey {
    &self.primary
  }
  pub fn fallbacks(&self) -> &[CookieKey] {
    &self.fallbacks
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedCookie<'a> {
  pub value: &'a str,
  pub rotated: bool,
}
const SIGNED_COOKIE_DOMAIN: &[u8] = b"cordis-server:signed-cookie:v2\0";
fn compute_cookie_mac(key: &CookieKey, name: &str, value: &str) -> [u8; 32] {
  let (nb, vb, mut hasher) = (name.as_bytes(), value.as_bytes(), cordis_integrity::Blake3Hasher::new_keyed(&key.0));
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
    let bad_val = (!matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)) as u8;
    let bad_attr = (b < 0x20 || b > 0x7E || b == b';') as u8;
    t[i] = bad_val | (bad_attr << 1);
    i += 1;
  }
  t
};
pub fn format_set_cookie(name: &str, value: &str, opt: &CookieOptions) -> Res<String> {
  let inner = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value);
  if !cordis_http::is_valid_http_token(name) || (super::scan_lut_or(inner.as_bytes(), &COOKIE_LUT) & 1) != 0 || ((opt.same_site == Some(SameSite::None) || opt.partitioned) && !opt.secure) {
    return Err(crate::ServerError::internal("invalid cookie"));
  }
  let expires = opt.expires.map(|ts| super::format_http_date_buf(ts).ok_or_else(|| crate::ServerError::internal("invalid cookie attribute"))).transpose()?;
  let extra = opt.domain.as_ref().map_or(0, |d| 9 + d.len()) + opt.path.as_ref().map_or(0, |p| 7 + p.len()) + usize::from(expires.is_some()) * 39 + 69;
  let mut out = String::with_capacity(name.len() + 1 + value.len() + extra);
  out.push_str(name);
  out.push('=');
  out.push_str(value);
  if let Some(ma) = opt.max_age {
    out.push_str("; Max-Age=");
    out.push_str(std::str::from_utf8(crate::fmt_i64(ma, &mut [0u8; 21])).unwrap_or("0"));
  }
  if let Some(s) = expires.as_ref().and_then(|e| std::str::from_utf8(e).ok()) {
    out.push_str("; Expires=");
    out.push_str(s);
  }
  if let Some(ref d) = opt.domain {
    if d.is_empty() || (super::scan_lut_or(d.as_bytes(), &COOKIE_LUT) & 2) != 0 {
      return Err(crate::ServerError::internal("invalid cookie attribute"));
    }
    out.push_str("; Domain=");
    out.push_str(d);
  }
  if let Some(ref p) = opt.path {
    if p.is_empty() || (super::scan_lut_or(p.as_bytes(), &COOKIE_LUT) & 2) != 0 {
      return Err(crate::ServerError::internal("invalid cookie attribute"));
    }
    out.push_str("; Path=");
    out.push_str(p);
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
