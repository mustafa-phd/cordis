use crate::error::HttpError;
use serde::{Serialize, de::DeserializeOwned};
use std::{borrow::Cow, cell::Cell, cell::RefCell};
use url::Url;
macro_rules! byte_table {
  (|$b:ident| $pred:expr) => {{
    let (mut t, mut i) = ([false; 256], 0usize);
    while i < 256 {
      let $b = i as u8;
      t[i] = $pred;
      i += 1;
    }
    t
  }};
}
pub(crate) const LOWER_HOST_BYTE: [bool; 256] = byte_table!(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'));
#[inline]
pub fn mime_type_for_path(path: &str) -> &'static str {
  let (b, len) = (path.as_bytes(), path.len());
  bail_if!(len < 3, "application/octet-stream");
  let (mut i, min_dot, mut dot) = (len, len.saturating_sub(6), usize::MAX);
  while i > min_dot {
    i -= 1;
    if b[i] == b'.' {
      dot = i;
      break;
    }
    bail_if!(matches!(b[i], b'/' | b'\\'), "application/octet-stream");
  }
  bail_if!(dot == usize::MAX || dot == 0 || dot + 2 > len || matches!(b[dot - 1], b'/' | b'\\'), "application/octet-stream");
  match b[dot + 1..] {
    [a, c] => match [a | 0x20, c | 0x20] {
      [b'j', b's'] => "text/javascript; charset=utf-8",
      [b'm', b'd'] => "text/plain; charset=utf-8",
      _ => "application/octet-stream",
    },
    [a, c, d] => match [a | 0x20, c | 0x20, d | 0x20] {
      [b'h', b't', b'm'] => "text/html; charset=utf-8",
      [b'c', b's', b's'] => "text/css; charset=utf-8",
      [b'm', b'j', b's'] => "text/javascript; charset=utf-8",
      [b't', b'x', b't'] | [b'c', b's', b'v'] | [b'l', b'o', b'g'] => "text/plain; charset=utf-8",
      [b'x', b'm', b'l'] => "application/xml; charset=utf-8",
      [b's', b'v', b'g'] => "image/svg+xml",
      [b'p', b'n', b'g'] => "image/png",
      [b'j', b'p', b'g'] => "image/jpeg",
      [b'g', b'i', b'f'] => "image/gif",
      [b'i', b'c', b'o'] => "image/x-icon",
      [b'p', b'd', b'f'] => "application/pdf",
      _ => "application/octet-stream",
    },
    [a, c, d, e] => match u32::from_ne_bytes([a, c, d, e]) | 0x2020_2020 {
      x if x == u32::from_ne_bytes(*b"html") => "text/html; charset=utf-8",
      x if x == u32::from_ne_bytes(*b"json") => "application/json; charset=utf-8",
      x if x == u32::from_ne_bytes(*b"jpeg") => "image/jpeg",
      x if x == u32::from_ne_bytes(*b"webp") => "image/webp",
      x if x == u32::from_ne_bytes(*b"wasm") => "application/wasm",
      _ => "application/octet-stream",
    },
    [a, c, d, e, b'2'] if (u32::from_ne_bytes([a, c, d, e]) | 0x2020_2020) == u32::from_ne_bytes(*b"woff") => "font/woff2",
    _ => "application/octet-stream",
  }
}
#[inline(always)]
fn hex_byte(b: &[u8], pos: usize) -> Option<u8> {
  bail_if!(pos + 2 >= b.len(), None);
  let (hi, lo) = (cordis_integrity::HEX_NIBBLE_LUT[b[pos + 1] as usize], cordis_integrity::HEX_NIBBLE_LUT[b[pos + 2] as usize]);
  ((hi | lo) < 16).then_some((hi << 4) | lo)
}
#[inline]
pub(crate) fn percent_decode_bytes(input: &[u8]) -> impl Iterator<Item = u8> + '_ {
  let mut pos = 0;
  std::iter::from_fn(move || {
    if pos >= input.len() {
      return None;
    }
    let (byte, step) = if input[pos] == b'%' { hex_byte(input, pos).map_or((b'%', 1), |d| (d, 3)) } else { (input[pos], 1) };
    pos += step;
    Some(byte)
  })
}
#[inline]
pub fn decode_percent_lenient(input: &str) -> Cow<'_, str> {
  let b = input.as_bytes();
  let Some((pct, first_byte)) = memchr::memchr_iter(b'%', b).find_map(|p| hex_byte(b, p).map(|d| (p, d))) else { return Cow::Borrowed(input) };
  if b.len() <= 128 {
    let (mut buf, mut w) = ([0u8; 128], pct + 1);
    buf[..pct].copy_from_slice(&b[..pct]);
    buf[pct] = first_byte;
    for byte in percent_decode_bytes(&b[pct + 3..]) {
      buf[w] = byte;
      w += 1;
    }
    let decoded = &buf[..w];
    return Cow::Owned(std::str::from_utf8(decoded).map_or_else(|_| String::from_utf8_lossy(decoded).into_owned(), str::to_owned));
  }
  let mut out = Vec::with_capacity(b.len() - 2);
  out.extend_from_slice(&b[..pct]);
  out.push(first_byte);
  out.extend(percent_decode_bytes(&b[pct + 3..]));
  Cow::Owned(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}
pub fn to_postcard_bytes<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> {
  cordis_integrity::codec::encode_postcard(v).map_err(|e| HttpError::decode_error(format!("postcard serialize: {e}")))
}
pub fn from_postcard_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
  cordis_integrity::codec::decode_postcard(b).map_err(|e| HttpError::decode_error(format!("postcard deserialize: {e}")))
}
pub use cordis_integrity::http::decode_percent_strict;
pub fn resolve_url(raw: &str, base_url: Option<&str>, params: &[(String, String)]) -> Result<Url, HttpError> {
  match base_url {
    Some(b) => {
      thread_local! { static TLS_BASE_URL: TlsSlotCache<Url, 4> = TlsSlotCache::new(); }
      TLS_BASE_URL.with(|c| c.with_or_try_insert(b, || Url::parse(b).map_err(|e| HttpError::invalid_url(format!("invalid base_url: {e}"))), |u| resolve_url_with_base(raw, Some(u), params)))
    }
    None => resolve_url_with_base(raw, None, params),
  }
}
fn is_sensitive_query_key(key: &str) -> bool {
  let mut buf = [0u8; 32];
  let Some(low) = crate::headers::ascii_lower_stack(key, &mut buf) else { return false };
  matches!(
    low,
    b"key"
      | b"api_key"
      | b"apikey"
      | b"api-key"
      | b"x-api-key"
      | b"token"
      | b"access_token"
      | b"access-token"
      | b"refresh_token"
      | b"refresh-token"
      | b"id_token"
      | b"id-token"
      | b"auth_token"
      | b"auth-token"
      | b"session_token"
      | b"session-token"
      | b"secret"
      | b"client_secret"
      | b"client-secret"
      | b"secret_key"
      | b"secret-key"
      | b"private_key"
      | b"private-key"
      | b"password"
      | b"passwd"
      | b"pwd"
      | b"auth"
      | b"authorization"
      | b"credential"
      | b"credentials"
      | b"signature"
      | b"sig"
      | b"session"
      | b"session_id"
      | b"session-id"
      | b"jwt"
      | b"bearer"
      | b"x-amz-signature"
      | b"x-amz-security-token"
      | b"x-amz-credential"
      | b"x-goog-signature"
      | b"x-goog-credential"
  )
}
fn has_sensitive_query(query: &str) -> bool {
  query.split('&').any(|pair| pair.split_once('=').is_some_and(|(k, v)| !v.is_empty() && is_sensitive_query_key(k)))
}
pub(crate) fn url_requires_sanitization(url: &Url) -> bool {
  !url.username().is_empty() || url.password().is_some() || url.query().is_some_and(has_sensitive_query)
}
fn redact_sensitive_query(s: &str) -> Cow<'_, str> {
  let Some(q) = memchr::memchr(b'?', s.as_bytes()) else { return Cow::Borrowed(s) };
  let after_q = &s[q + 1..];
  let (query, frag) = memchr::memchr(b'#', after_q.as_bytes()).map_or((after_q, ""), |h| (&after_q[..h], &after_q[h..]));
  bail_if!(!has_sensitive_query(query), Cow::Borrowed(s));
  let mut out = String::with_capacity(s.len());
  out.push_str(&s[..=q]);
  for (idx, pair) in query.split('&').enumerate() {
    if idx > 0 {
      out.push('&');
    }
    match pair.split_once('=') {
      Some((k, v)) if !v.is_empty() && is_sensitive_query_key(k) => {
        out.push_str(k);
        out.push_str("=[REDACTED]");
      }
      _ => out.push_str(pair),
    }
  }
  out.push_str(frag);
  Cow::Owned(out)
}
fn strip_parsed_userinfo(mut url: Url) -> String {
  (!url.username().is_empty() || url.password().is_some()).then(|| (url.set_username(""), url.set_password(None)));
  url.into()
}
fn redact_or_owned(stripped: Cow<'_, str>) -> String {
  match redact_sensitive_query(&stripped) {
    Cow::Borrowed(_) => stripped.into_owned(),
    Cow::Owned(redacted) => redacted,
  }
}
pub(crate) fn sanitize_parsed_url_owned(url: Url) -> String {
  redact_or_owned(Cow::Owned(strip_parsed_userinfo(url)))
}
pub fn sanitize_parsed_url(url: &Url) -> String {
  let stripped = if url.username().is_empty() && url.password().is_none() {
    Cow::Borrowed(url.as_str())
  } else {
    let (s, after_scheme) = (url.as_str(), url.scheme().len() + 3);
    let userinfo_len = url.username().len() + url.password().map_or(0, |p| 1 + p.len());
    if s.as_bytes().get(url.scheme().len()..after_scheme) == Some(b"://") && s.as_bytes().get(after_scheme + userinfo_len) == Some(&b'@') {
      let mut out = String::with_capacity(s.len() - userinfo_len - 1);
      out.push_str(&s[..after_scheme]);
      out.push_str(&s[after_scheme + userinfo_len + 1..]);
      Cow::Owned(out)
    } else {
      Cow::Owned(strip_parsed_userinfo(url.clone()))
    }
  };
  redact_or_owned(stripped)
}
const SIMPLE_PATH_BYTE: [bool; 256] = byte_table!(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'~'));
pub(crate) fn resolve_url_with_base(raw: &str, base: Option<&Url>, params: &[(String, String)]) -> Result<Url, HttpError> {
  let join = |b: &Url| b.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}")));
  let mut url = match (raw.as_bytes(), base) {
    ([b'/', rest @ ..], Some(b)) if rest.first() != Some(&b'/') && matches!(b.scheme(), "http" | "https") && rest.iter().all(|&c| SIMPLE_PATH_BYTE[c as usize]) => {
      let mut u = b.clone();
      u.set_query(None);
      u.set_fragment(None);
      u.set_path(raw);
      u
    }
    ([b'/' | b'?' | b'#', ..], Some(b)) => join(b)?,
    (_, Some(b)) => Url::parse(raw).or_else(|_| join(b))?,
    (_, None) => Url::parse(raw).map_err(|e| HttpError::invalid_url(format!("invalid URL '{}': {e}", sanitize_url(raw))))?,
  };
  if !params.is_empty() {
    url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
  }
  Ok(url)
}
pub(crate) fn strip_raw_url_userinfo(raw: &str) -> Cow<'_, str> {
  if memchr::memchr(b'@', raw.as_bytes()).is_none() {
    return Cow::Borrowed(raw);
  }
  if let Some(scheme_end) = raw.find("://") {
    let after_scheme = scheme_end + 3;
    let rest = &raw[after_scheme..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if let Some(at) = rest[..auth_end].rfind('@') {
      let mut out = String::with_capacity(raw.len() - at - 1);
      out.push_str(&raw[..after_scheme]);
      out.push_str(&rest[at + 1..]);
      return Cow::Owned(out);
    }
  }
  Cow::Borrowed(raw)
}
pub fn sanitize_url(raw: &str) -> String {
  let stripped = match memchr::memchr(b'@', raw.as_bytes()) {
    None => Cow::Borrowed(raw),
    Some(_) => Url::parse(raw).map_or_else(|_| strip_raw_url_userinfo(raw), |u| Cow::Owned(strip_parsed_userinfo(u))),
  };
  redact_or_owned(stripped)
}
pub(crate) struct TlsSlotCache<V, const N: usize> {
  slots: RefCell<[(zeroize::Zeroizing<String>, Option<V>); N]>,
  idx: Cell<usize>,
}
impl<V, const N: usize> TlsSlotCache<V, N> {
  pub(crate) fn new() -> Self {
    Self { slots: RefCell::new(std::array::from_fn(|_| (zeroize::Zeroizing::new(String::new()), None))), idx: Cell::new(0) }
  }
  #[inline(always)]
  pub(crate) fn with_or_try_insert<R, E>(&self, key: &str, build: impl FnOnce() -> Result<V, E>, f: impl FnOnce(&V) -> Result<R, E>) -> Result<R, E> {
    {
      let slots = self.slots.borrow();
      if let Some(v) = slots[0].1.as_ref().filter(|_| slots[0].0.as_str() == key).or_else(|| slots[1..].iter().find_map(|(k, v)| (k.as_str() == key).then_some(v.as_ref())).flatten()) {
        return f(v);
      }
    }
    let val = build()?;
    let res = f(&val);
    let cur = self.idx.get();
    self.idx.set((cur + 1) % N);
    self.slots.borrow_mut()[cur] = (zeroize::Zeroizing::new(key.to_owned()), Some(val));
    res
  }
}
