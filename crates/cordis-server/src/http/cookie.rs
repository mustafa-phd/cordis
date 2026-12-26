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
#[inline]
pub(crate) fn iter_cookie_pairs(header: &str) -> impl Iterator<Item = (&str, &str)> {
  header.split(';').filter_map(|p| {
    let (k, v) = p.split_once('=')?;
    let n = super::trim_http_ows(k);
    (!n.is_empty()).then(|| (n, super::trim_http_ows(v).trim_matches('"')))
  })
}

pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
  if out.is_empty() && !header.is_empty() {
    let approx = header.as_bytes().iter().filter(|&&b| b == b';').count() + 1;
    out.reserve(approx);
  }
  for (n, v) in iter_cookie_pairs(header) {
    if !out.contains_key(n) {
      out.insert(n.to_owned(), v.to_owned());
    }
  }
}

/// 32-byte symmetric signing key for authenticated cookies.
#[derive(Clone, PartialEq, Eq)]
pub struct CookieKey([u8; 32]);

impl std::fmt::Debug for CookieKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_tuple("CookieKey").field(&"[REDACTED]").finish()
  }
}

impl CookieKey {
  /// Constructs a key directly from 32 raw bytes.
  pub const fn from_bytes(bytes: [u8; 32]) -> Self {
    Self(bytes)
  }
  /// Derives a 32-byte key from an arbitrary secret slice via BLAKE3.
  pub fn from_secret(secret: &[u8]) -> Self {
    Self(*cordis_integrity::blake3_hash(secret).as_bytes())
  }
}

/// Key ring supporting zero-downtime cookie signing key rotation.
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

/// Result of verifying a signed cookie value against a [`CookieKeyRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedCookie<'a> {
  pub value: &'a str,
  /// `true` when verified with a fallback key rather than the primary key, indicating the caller may lazily re-sign the cookie.
  pub rotated: bool,
}

const SIGNED_COOKIE_DOMAIN: &[u8] = b"cordis-server:signed-cookie:v1\0";

fn compute_cookie_mac(key: &CookieKey, name: &str, value: &str) -> [u8; 32] {
  const BLOCK: usize = 64;
  let mut ipad = [0x36u8; BLOCK];
  let mut opad = [0x5cu8; BLOCK];
  for i in 0..32 {
    ipad[i] ^= key.0[i];
    opad[i] ^= key.0[i];
  }
  let mut inner = cordis_integrity::Blake3Hasher::new();
  inner.update(&ipad);
  inner.update(SIGNED_COOKIE_DOMAIN);
  inner.update(&(name.len() as u64).to_le_bytes());
  inner.update(name.as_bytes());
  inner.update(&(value.len() as u64).to_le_bytes());
  inner.update(value.as_bytes());
  let inner_digest = inner.finalize();

  let mut outer = cordis_integrity::Blake3Hasher::new();
  outer.update(&opad);
  outer.update(inner_digest.as_bytes());
  *outer.finalize().as_bytes()
}

/// Signs `value` bound to `name` using the primary key in `ring`, returning `"{value}.{hex_tag}"`.
pub fn sign_cookie_value(name: &str, value: &str, ring: &CookieKeyRing) -> String {
  let tag = compute_cookie_mac(&ring.primary, name, value);
  let hex = cordis_integrity::encode_hex_lower(&tag);
  let mut out = String::with_capacity(value.len() + 1 + hex.len());
  out.push_str(value);
  out.push('.');
  out.push_str(&hex);
  out
}

/// Verifies a signed cookie value bound to `name` against `ring`'s primary and fallback keys in constant time.
pub fn verify_cookie_value<'a>(name: &str, signed: &'a str, ring: &CookieKeyRing) -> Option<VerifiedCookie<'a>> {
  let (value, hex_tag) = signed.rsplit_once('.')?;
  let tag: [u8; 32] = cordis_integrity::decode_hex_array(hex_tag).ok()?;
  if cordis_integrity::constant_time_eq_32(&compute_cookie_mac(&ring.primary, name, value), &tag) {
    return Some(VerifiedCookie { value, rotated: false });
  }
  for key in &ring.fallbacks {
    if cordis_integrity::constant_time_eq_32(&compute_cookie_mac(key, name, value), &tag) {
      return Some(VerifiedCookie { value, rotated: true });
    }
  }
  None
}

// 0 = valid cookie-octet, 1 = invalid
const COOKIE_VAL_INVALID: [u8; 256] = {
  let mut t = [1u8; 256];
  let mut b = 0usize;
  while b < 256 {
    if matches!(b as u8, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E) {
      t[b] = 0;
    }
    b += 1;
  }
  t
};

// 0 = valid attr byte (0x20..=0x7E excluding ';'), 1 = invalid
const COOKIE_ATTR_INVALID: [u8; 256] = {
  let mut t = [1u8; 256];
  let mut b = 0x20usize;
  while b <= 0x7E {
    if b as u8 != b';' {
      t[b] = 0;
    }
    b += 1;
  }
  t
};

#[inline]
fn all_valid_lut(bytes: &[u8], lut: &[u8; 256]) -> bool {
  let mut bad = 0u8;
  let (chunks, rem) = bytes.as_chunks::<4>();
  for c in chunks {
    bad |= lut[c[0] as usize] | lut[c[1] as usize] | lut[c[2] as usize] | lut[c[3] as usize];
  }
  for &b in rem {
    bad |= lut[b as usize];
  }
  bad == 0
}

pub fn format_set_cookie(name: &str, value: &str, opt: &CookieOptions) -> Res<String> {
  let inner = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value);
  if !cordis_http::is_valid_http_token(name) || !all_valid_lut(inner.as_bytes(), &COOKIE_VAL_INVALID) || ((opt.same_site == Some(SameSite::None) || opt.partitioned) && !opt.secure) {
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
  for (label, attr) in [("; Domain=", &opt.domain), ("; Path=", &opt.path)] {
    if let Some(v) = attr {
      if v.is_empty() || !all_valid_lut(v.as_bytes(), &COOKIE_ATTR_INVALID) {
        return Err(crate::ServerError::internal("invalid cookie attribute"));
      }
      out.push_str(label);
      out.push_str(v);
    }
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
