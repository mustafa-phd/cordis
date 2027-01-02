use crate::{Headers, Res};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use cordis_integrity::symmetric_key::{SYMMETRIC_KEY_LEN, SymmetricKey, SymmetricKeyRing};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use zeroize::Zeroizing;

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
  let nb = name.as_bytes();
  let prefix_ok = if nb.len() >= 9 && nb[..9].eq_ignore_ascii_case(b"__secure-") {
    opt.secure
  } else if nb.len() >= 7 && nb[..7].eq_ignore_ascii_case(b"__host-") {
    opt.secure && opt.domain.is_none() && opt.path.as_deref() == Some("/")
  } else {
    true
  };
  ensure!(
    cordis_http::is_valid_http_token(name) && prefix_ok && (super::scan_lut_or(inner.as_bytes(), &COOKIE_LUT) & 1) == 0 && !((opt.same_site == Some(SameSite::None) || opt.partitioned) && !opt.secure),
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

macro_rules! impl_keyed_jar_common {
  ($ty:ident) => {
    impl $ty {
      #[inline]
      pub fn from_jar(jar: CookieJar, ring: Arc<CookieKeyRing>) -> Self {
        Self { jar, ring }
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
  };
}

#[derive(Debug, Clone)]
pub struct SignedCookieJar {
  jar: CookieJar,
  ring: Arc<CookieKeyRing>,
}
impl_keyed_jar_common!(SignedCookieJar);

impl SignedCookieJar {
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
}

const PRIVATE_COOKIE_KEY_DOMAIN: &[u8] = b"cordis-server:private-cookie-key:v1\0";
const PRIVATE_COOKIE_AAD_DOMAIN: &[u8] = b"cordis-server:private-cookie:v1\0";
const PRIVATE_COOKIE_AAD_STACK_CAP: usize = 256;
const PRIVATE_COOKIE_NONCE_LEN: usize = 24;
const PRIVATE_COOKIE_TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedCookie {
  pub value: String,
  pub rotated: bool,
}

#[inline]
fn derive_private_cookie_cipher(key: &CookieKey) -> XChaCha20Poly1305 {
  let subkey = Zeroizing::new(*key.keyed_hash(PRIVATE_COOKIE_KEY_DOMAIN).as_bytes());
  XChaCha20Poly1305::new(subkey.as_ref().into())
}

#[inline]
fn with_private_cookie_aad<R>(name: &str, f: impl FnOnce(&[u8]) -> R) -> R {
  let nb = name.as_bytes();
  let total = PRIVATE_COOKIE_AAD_DOMAIN.len() + 8 + nb.len();
  if total <= PRIVATE_COOKIE_AAD_STACK_CAP {
    let mut buf = [0u8; PRIVATE_COOKIE_AAD_STACK_CAP];
    let pfx_len = PRIVATE_COOKIE_AAD_DOMAIN.len();
    buf[..pfx_len].copy_from_slice(PRIVATE_COOKIE_AAD_DOMAIN);
    buf[pfx_len..pfx_len + 8].copy_from_slice(&(nb.len() as u64).to_le_bytes());
    buf[pfx_len + 8..total].copy_from_slice(nb);
    f(&buf[..total])
  } else {
    let mut aad = Vec::with_capacity(total);
    aad.extend_from_slice(PRIVATE_COOKIE_AAD_DOMAIN);
    aad.extend_from_slice(&(nb.len() as u64).to_le_bytes());
    aad.extend_from_slice(nb);
    f(&aad)
  }
}

fn fill_private_cookie_nonce(buf: &mut [u8; PRIVATE_COOKIE_NONCE_LEN]) -> Res<()> {
  #[cfg(not(target_arch = "wasm32"))]
  {
    getrandom::fill(buf).map_err(|e| crate::ServerError::internal(format!("cookie nonce generation failed: {e}")))
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = buf;
    Err(crate::ServerError::internal("cookie nonce generation unavailable on wasm32"))
  }
}

fn encrypt_cookie_with_cipher(name: &str, value: &str, cipher: &XChaCha20Poly1305) -> Res<String> {
  let mut nonce_bytes = [0u8; PRIVATE_COOKIE_NONCE_LEN];
  fill_private_cookie_nonce(&mut nonce_bytes)?;
  let mut buf = Vec::with_capacity(PRIVATE_COOKIE_NONCE_LEN + value.len() + PRIVATE_COOKIE_TAG_LEN);
  buf.extend_from_slice(&nonce_bytes);
  buf.extend_from_slice(value.as_bytes());
  let tag = with_private_cookie_aad(name, |aad| cipher.encrypt_in_place_detached(XNonce::from_slice(&nonce_bytes), aad, &mut buf[PRIVATE_COOKIE_NONCE_LEN..]))
    .map_err(|_| crate::ServerError::internal("cookie encryption failed"))?;
  buf.extend_from_slice(tag.as_slice());
  Ok(URL_SAFE_NO_PAD.encode(&buf))
}

fn decrypt_cookie_in_place<'a, I>(name: &str, encrypted: &str, primary: &XChaCha20Poly1305, fallbacks: I) -> Option<DecryptedCookie>
where
  I: IntoIterator<Item = &'a XChaCha20Poly1305>,
{
  let mut raw = URL_SAFE_NO_PAD.decode(encrypted).ok()?;
  if raw.len() < PRIVATE_COOKIE_NONCE_LEN + PRIVATE_COOKIE_TAG_LEN {
    return None;
  }
  let ct_end = raw.len() - PRIVATE_COOKIE_TAG_LEN;
  let mut nonce_bytes = [0u8; PRIVATE_COOKIE_NONCE_LEN];
  nonce_bytes.copy_from_slice(&raw[..PRIVATE_COOKIE_NONCE_LEN]);
  let mut tag_bytes = [0u8; PRIVATE_COOKIE_TAG_LEN];
  tag_bytes.copy_from_slice(&raw[ct_end..]);
  let nonce = XNonce::from_slice(&nonce_bytes);
  let tag = Tag::from_slice(&tag_bytes);
  let rotated = with_private_cookie_aad(name, |aad| {
    if primary.decrypt_in_place_detached(nonce, aad, &mut raw[PRIVATE_COOKIE_NONCE_LEN..ct_end], tag).is_ok() {
      return Some(false);
    }
    for fb in fallbacks {
      if fb.decrypt_in_place_detached(nonce, aad, &mut raw[PRIVATE_COOKIE_NONCE_LEN..ct_end], tag).is_ok() {
        return Some(true);
      }
    }
    None
  })?;
  let pt_len = ct_end - PRIVATE_COOKIE_NONCE_LEN;
  raw.copy_within(PRIVATE_COOKIE_NONCE_LEN..ct_end, 0);
  raw.truncate(pt_len);
  let value = String::from_utf8(raw).ok()?;
  Some(DecryptedCookie { value, rotated })
}

/// Pre-derived `XChaCha20Poly1305` cipher ring for zero-derivation private cookie encryption/decryption.
#[derive(Clone)]
pub struct PrivateCookieKeyRing {
  primary: XChaCha20Poly1305,
  fallbacks: Box<[XChaCha20Poly1305]>,
}

impl std::fmt::Debug for PrivateCookieKeyRing {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("PrivateCookieKeyRing").field("fallbacks", &self.fallbacks.len()).finish()
  }
}

impl PrivateCookieKeyRing {
  pub fn new(key: &CookieKey) -> Self {
    Self { primary: derive_private_cookie_cipher(key), fallbacks: Box::new([]) }
  }

  pub fn from_key_ring(ring: &CookieKeyRing) -> Self {
    let primary = derive_private_cookie_cipher(ring.primary());
    let fallbacks = ring.fallbacks().iter().map(derive_private_cookie_cipher).collect::<Vec<_>>().into_boxed_slice();
    Self { primary, fallbacks }
  }

  #[inline]
  pub fn encrypt(&self, name: &str, value: &str) -> Res<String> {
    encrypt_cookie_with_cipher(name, value, &self.primary)
  }

  #[inline]
  pub fn decrypt(&self, name: &str, encrypted: &str) -> Option<DecryptedCookie> {
    decrypt_cookie_in_place(name, encrypted, &self.primary, self.fallbacks.iter())
  }
}

impl From<&CookieKeyRing> for PrivateCookieKeyRing {
  #[inline]
  fn from(ring: &CookieKeyRing) -> Self {
    Self::from_key_ring(ring)
  }
}

impl From<CookieKeyRing> for PrivateCookieKeyRing {
  #[inline]
  fn from(ring: CookieKeyRing) -> Self {
    Self::from_key_ring(&ring)
  }
}

pub fn encrypt_cookie_value(name: &str, value: &str, ring: &CookieKeyRing) -> Res<String> {
  let cipher = derive_private_cookie_cipher(ring.primary());
  encrypt_cookie_with_cipher(name, value, &cipher)
}

pub fn decrypt_cookie_value(name: &str, encrypted: &str, ring: &CookieKeyRing) -> Option<DecryptedCookie> {
  let mut raw = URL_SAFE_NO_PAD.decode(encrypted).ok()?;
  if raw.len() < PRIVATE_COOKIE_NONCE_LEN + PRIVATE_COOKIE_TAG_LEN {
    return None;
  }
  let ct_end = raw.len() - PRIVATE_COOKIE_TAG_LEN;
  let mut nonce_bytes = [0u8; PRIVATE_COOKIE_NONCE_LEN];
  nonce_bytes.copy_from_slice(&raw[..PRIVATE_COOKIE_NONCE_LEN]);
  let mut tag_bytes = [0u8; PRIVATE_COOKIE_TAG_LEN];
  tag_bytes.copy_from_slice(&raw[ct_end..]);
  let nonce = XNonce::from_slice(&nonce_bytes);
  let tag = Tag::from_slice(&tag_bytes);
  let rotated = with_private_cookie_aad(name, |aad| {
    let primary = derive_private_cookie_cipher(ring.primary());
    if primary.decrypt_in_place_detached(nonce, aad, &mut raw[PRIVATE_COOKIE_NONCE_LEN..ct_end], tag).is_ok() {
      return Some(false);
    }
    for key in ring.fallbacks() {
      let fb = derive_private_cookie_cipher(key);
      if fb.decrypt_in_place_detached(nonce, aad, &mut raw[PRIVATE_COOKIE_NONCE_LEN..ct_end], tag).is_ok() {
        return Some(true);
      }
    }
    None
  })?;
  let pt_len = ct_end - PRIVATE_COOKIE_NONCE_LEN;
  raw.copy_within(PRIVATE_COOKIE_NONCE_LEN..ct_end, 0);
  raw.truncate(pt_len);
  let value = String::from_utf8(raw).ok()?;
  Some(DecryptedCookie { value, rotated })
}

#[derive(Debug, Clone)]
enum PrivateCookieRing {
  PreDerived(Arc<PrivateCookieKeyRing>),
  Raw(Arc<CookieKeyRing>),
}

#[derive(Debug, Clone)]
pub struct PrivateCookieJar {
  jar: CookieJar,
  ring: PrivateCookieRing,
}

impl PrivateCookieJar {
  #[inline]
  pub fn from_jar(jar: CookieJar, ring: Arc<CookieKeyRing>) -> Self {
    Self { jar, ring: PrivateCookieRing::Raw(ring) }
  }

  #[inline]
  pub fn from_private_ring(jar: CookieJar, ring: Arc<PrivateCookieKeyRing>) -> Self {
    Self { jar, ring: PrivateCookieRing::PreDerived(ring) }
  }

  pub fn remove(mut self, name: impl Into<String>, options: CookieOptions) -> Self {
    self.jar = self.jar.remove(name, options);
    self
  }

  #[inline]
  pub(crate) fn into_jar(self) -> CookieJar {
    self.jar
  }

  #[inline]
  pub fn get_decrypted(&self, name: &str) -> Option<DecryptedCookie> {
    let val = self.jar.get(name)?;
    match &self.ring {
      PrivateCookieRing::PreDerived(r) => r.decrypt(name, val),
      PrivateCookieRing::Raw(r) => decrypt_cookie_value(name, val, r),
    }
  }

  #[inline]
  pub fn get(&self, name: &str) -> Option<String> {
    self.get_decrypted(name).map(|v| v.value)
  }

  pub fn add(mut self, name: impl Into<String>, value: impl Into<String>, options: CookieOptions) -> Res<Self> {
    let (name, value) = (name.into(), value.into());
    let encrypted = match &self.ring {
      PrivateCookieRing::PreDerived(r) => r.encrypt(&name, &value)?,
      PrivateCookieRing::Raw(r) => encrypt_cookie_value(&name, &value, r)?,
    };
    self.jar = self.jar.add(name, encrypted, options);
    Ok(self)
  }
}
