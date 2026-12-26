use std::borrow::Cow;
use std::cell::{Cell, RefCell};

use serde::{Serialize, de::DeserializeOwned};
use url::Url;

use crate::error::HttpError;

const HEX_LUT: [u8; 256] = {
  let mut t = [0xFFu8; 256];
  let mut i = 0usize;
  while i < 10 {
    t[(b'0' as usize) + i] = i as u8;
    i += 1;
  }
  let mut j = 0usize;
  while j < 6 {
    t[(b'a' as usize) + j] = (10 + j) as u8;
    t[(b'A' as usize) + j] = (10 + j) as u8;
    j += 1;
  }
  t
};

const SAFE_URL_BYTE: [bool; 256] = {
  let mut t = [false; 256];
  let mut b = 0x21usize;
  while b < 0x7F {
    t[b] = !matches!(b as u8, b'\\' | b'<' | b'>' | b'"' | b'`' | b'{' | b'}');
    b += 1;
  }
  t
};

const LOWER_HOST_BYTE: [bool; 256] = {
  let mut t = [false; 256];
  let mut b = b'a' as usize;
  while b <= b'z' as usize {
    t[b] = true;
    b += 1;
  }
  let mut d = b'0' as usize;
  while d <= b'9' as usize {
    t[d] = true;
    d += 1;
  }
  t[b'-' as usize] = true;
  t[b'.' as usize] = true;
  t
};

const SIMPLE_PATH_BYTE: [bool; 256] = {
  let mut t = [false; 256];
  let mut b = 0x21usize;
  while b < 0x7F {
    t[b] = !matches!(b as u8, b'?' | b'#' | b'\\' | b'%' | b'<' | b'>' | b'"' | b'`' | b'{' | b'}');
    b += 1;
  }
  t
};

const fn pack_ext(s: &[u8]) -> u64 {
  let mut out = 0u64;
  let mut i = 0usize;
  while i < s.len() {
    out |= (s[i] as u64) << (i * 8);
    i += 1;
  }
  out
}

#[inline]
pub fn mime_type_for_path(path: &str) -> &'static str {
  let bytes = path.as_bytes();
  let len = bytes.len();
  if len < 3 {
    return "application/octet-stream";
  }
  let mut i = len;
  let min_dot = len.saturating_sub(6);
  let mut dot = usize::MAX;
  while i > min_dot {
    i -= 1;
    let b = bytes[i];
    if b == b'.' {
      dot = i;
      break;
    }
    if b == b'/' || b == b'\\' {
      return "application/octet-stream";
    }
  }
  if dot == usize::MAX || dot == 0 || dot + 2 > len {
    return "application/octet-stream";
  }
  let prev = bytes[dot - 1];
  if prev == b'/' || prev == b'\\' {
    return "application/octet-stream";
  }
  let ext = &bytes[dot + 1..];
  let mut key = 0u64;
  let mut shift = 0u32;
  for &b in ext {
    if b >= 0x80 {
      return "application/octet-stream";
    }
    key |= u64::from(b.to_ascii_lowercase()) << shift;
    shift += 8;
  }
  const HTML: u64 = pack_ext(b"html");
  const HTM: u64 = pack_ext(b"htm");
  const CSS: u64 = pack_ext(b"css");
  const JS: u64 = pack_ext(b"js");
  const MJS: u64 = pack_ext(b"mjs");
  const JSON: u64 = pack_ext(b"json");
  const TXT: u64 = pack_ext(b"txt");
  const MD: u64 = pack_ext(b"md");
  const CSV: u64 = pack_ext(b"csv");
  const LOG: u64 = pack_ext(b"log");
  const XML: u64 = pack_ext(b"xml");
  const SVG: u64 = pack_ext(b"svg");
  const PNG: u64 = pack_ext(b"png");
  const JPG: u64 = pack_ext(b"jpg");
  const JPEG: u64 = pack_ext(b"jpeg");
  const GIF: u64 = pack_ext(b"gif");
  const WEBP: u64 = pack_ext(b"webp");
  const ICO: u64 = pack_ext(b"ico");
  const WOFF2: u64 = pack_ext(b"woff2");
  const WASM: u64 = pack_ext(b"wasm");
  const PDF: u64 = pack_ext(b"pdf");
  match key {
    HTML | HTM => "text/html; charset=utf-8",
    CSS => "text/css; charset=utf-8",
    JS | MJS => "text/javascript; charset=utf-8",
    JSON => "application/json; charset=utf-8",
    TXT | MD | CSV | LOG => "text/plain; charset=utf-8",
    XML => "application/xml; charset=utf-8",
    SVG => "image/svg+xml",
    PNG => "image/png",
    JPG | JPEG => "image/jpeg",
    GIF => "image/gif",
    WEBP => "image/webp",
    ICO => "image/x-icon",
    WOFF2 => "font/woff2",
    WASM => "application/wasm",
    PDF => "application/pdf",
    _ => "application/octet-stream",
  }
}

#[cold]
fn decode_percent_lenient_bytes(b: &[u8], mut out: Vec<u8>, mut pos: usize) -> Cow<'static, str> {
  let len = b.len();
  while pos < len {
    let start = pos;
    while pos < len && b[pos] != b'%' {
      pos += 1;
    }
    if pos > start {
      out.extend_from_slice(&b[start..pos]);
    }
    if pos >= len {
      break;
    }
    if pos + 2 < len {
      let hi = HEX_LUT[b[pos + 1] as usize];
      let lo = HEX_LUT[b[pos + 2] as usize];
      if (hi | lo) < 0x10 {
        out.push((hi << 4) | lo);
        pos += 3;
        continue;
      }
    }
    out.push(b'%');
    pos += 1;
  }
  match String::from_utf8(out) {
    Ok(s) => Cow::Owned(s),
    Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
  }
}

crate::fwd_methods! {
  #[inline]
  pub fn decode_percent_lenient(input: &str) -> Cow<'_, str> {
    let b = input.as_bytes();
    let Some(first) = memchr::memchr(b'%', b) else {
      return Cow::Borrowed(input);
    };
    let len = b.len();
    let mut out = String::with_capacity(len);
    out.push_str(&input[..first]);
    let mut pos = first;
    while pos < len {
      if pos + 2 < len {
        let hi = HEX_LUT[b[pos + 1] as usize];
        let lo = HEX_LUT[b[pos + 2] as usize];
        if (hi | lo) < 0x10 {
          let byte = (hi << 4) | lo;
          if byte < 0x80 {
            out.push(byte as char);
            pos += 3;
          } else {
            let mut vec = out.into_bytes();
            vec.push(byte);
            return decode_percent_lenient_bytes(b, vec, pos + 3);
          }
        } else {
          out.push('%');
          pos += 1;
        }
      } else {
        out.push_str(&input[pos..]);
        break;
      }
      let start = pos;
      while pos < len && b[pos] != b'%' {
        pos += 1;
      }
      if pos > start {
        out.push_str(&input[start..pos]);
      }
    }
    Cow::Owned(out)
  }
  pub fn sanitize_parsed_url(url: &Url) -> String {
    if url.username().is_empty() && url.password().is_none() {
      return url.as_str().to_owned();
    }
    let s = url.as_str();
    let after_scheme = url.scheme().len() + 3;
    let userinfo_len = url.username().len() + url.password().map_or(0, |p| 1 + p.len());
    if s.as_bytes().get(url.scheme().len()..after_scheme) == Some(b"://") && s.as_bytes().get(after_scheme + userinfo_len) == Some(&b'@') {
      let mut out = String::with_capacity(s.len() - userinfo_len - 1);
      out.push_str(&s[..after_scheme]);
      out.push_str(&s[after_scheme + userinfo_len + 1..]);
      return out;
    }
    let mut c = url.clone();
    let _ = (c.set_username(""), c.set_password(None));
    c.into()
  }
  pub(crate) fn sanitize_parsed_url_owned(mut url: Url) -> String {
    if !url.username().is_empty() || url.password().is_some() {
      let _ = (url.set_username(""), url.set_password(None));
    }
    url.into()
  }
  pub fn to_postcard_bytes<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> { cordis_integrity::codec::encode_postcard(v).map_err(|e| HttpError::decode_error(format!("postcard serialize: {e}"))) }
  pub fn from_postcard_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> { cordis_integrity::codec::decode_postcard(b).map_err(|e| HttpError::decode_error(format!("postcard deserialize: {e}"))) }
  pub(crate) fn check_redirect_scheme(method: &str, from_url: &Url, next_url: &Url) -> Result<(), HttpError> {
    if !matches!(next_url.scheme(), "http" | "https") {
      return Err(HttpError::redirect_error(method, from_url.as_str(), format!("disallowed redirect scheme: {}", next_url.scheme())));
    }
    if from_url.scheme().eq_ignore_ascii_case("https") && next_url.scheme().eq_ignore_ascii_case("http") {
      return Err(HttpError::redirect_error(method, from_url.as_str(), "HTTPS to HTTP downgrade redirect blocked"));
    }
    Ok(())
  }
}

#[inline]
fn has_dot_segment(path: &[u8]) -> bool {
  memchr::memchr_iter(b'.', path).any(|i| i > 0 && matches!(path[i - 1], b'/' | b'.'))
}

#[inline]
fn join_fast(base: &Url, raw: &str) -> Result<Url, HttpError> {
  let b = raw.as_bytes();
  if b.first() == Some(&b'/') && b.get(1) != Some(&b'/') && matches!(base.scheme(), "http" | "https") && b.iter().all(|&c| SIMPLE_PATH_BYTE[c as usize]) && !has_dot_segment(b) {
    let mut u = base.clone();
    if u.query().is_some() {
      u.set_query(None);
    }
    if u.fragment().is_some() {
      u.set_fragment(None);
    }
    u.set_path(raw);
    return Ok(u);
  }
  base.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}")))
}

fn resolve_url_inner<'a>(raw: &str, base: impl FnOnce() -> Result<Option<Cow<'a, Url>>, HttpError>, params: &[(String, String)]) -> Result<Url, HttpError> {
  let mut url = if matches!(raw.as_bytes().first(), Some(b'/' | b'?' | b'#')) {
    match base()? {
      Some(b) => join_fast(&b, raw)?,
      None => Url::parse(raw).map_err(|e| HttpError::invalid_url(format!("invalid URL '{raw}': {e}")))?,
    }
  } else {
    match Url::parse(raw) {
      Ok(u) => u,
      Err(e1) => match base()? {
        Some(b) => join_fast(&b, raw)?,
        None => return Err(HttpError::invalid_url(format!("invalid URL '{raw}': {e1}"))),
      },
    }
  };
  if !params.is_empty() {
    url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
  }
  Ok(url)
}

pub(crate) struct TlsSlotCache<V, const N: usize> {
  slots: RefCell<[(String, Option<V>); N]>,
  idx: Cell<usize>,
}
impl<V, const N: usize> TlsSlotCache<V, N> {
  pub(crate) fn new() -> Self {
    Self { slots: RefCell::new(std::array::from_fn(|_| (String::new(), None))), idx: Cell::new(0) }
  }
  #[inline]
  pub(crate) fn get_with<R>(&self, key: &str, f: impl FnOnce(&V) -> R) -> Option<R> {
    let slots = self.slots.borrow();
    slots.iter().find(|(k, _)| k.as_str() == key).and_then(|(_, v)| v.as_ref()).map(f)
  }
  #[inline]
  pub(crate) fn insert(&self, key: &str, val: V) {
    let cur = self.idx.get();
    self.idx.set((cur + 1) % N);
    self.slots.borrow_mut()[cur] = (key.to_owned(), Some(val));
  }
  #[inline]
  pub(crate) fn get_or_try_insert<E>(&self, key: &str, build: impl FnOnce() -> Result<V, E>) -> Result<V, E>
  where
    V: Clone,
  {
    if let Some(hit) = self.get_with(key, V::clone) {
      return Ok(hit);
    }
    let val = build()?;
    self.insert(key, val.clone());
    Ok(val)
  }
}

fn parse_base_url_cached(raw: &str) -> Result<Url, HttpError> {
  thread_local! {
    static TLS_BASE_URL: TlsSlotCache<Url, 4> = TlsSlotCache::new();
  }
  TLS_BASE_URL.with(|c| c.get_or_try_insert(raw, || Url::parse(raw).map_err(|e| HttpError::invalid_url(format!("invalid base_url: {e}")))))
}

pub fn resolve_url(raw: &str, base_url: Option<&str>, params: &[(String, String)]) -> Result<Url, HttpError> {
  resolve_url_inner(raw, || base_url.map(|b| parse_base_url_cached(b).map(Cow::Owned)).transpose(), params)
}

pub(crate) fn decode_percent_strict_cow(input: &str) -> Result<Cow<'_, str>, &'static str> {
  let b = input.as_bytes();
  let Some(first) = memchr::memchr(b'%', b) else {
    return Ok(Cow::Borrowed(input));
  };
  let mut out = Vec::with_capacity(b.len().saturating_sub(2));
  let mut pos = 0usize;
  let mut pct = first;
  loop {
    if pct + 2 >= b.len() {
      return Err("malformed percent-encoding");
    }
    let hi = HEX_LUT[b[pct + 1] as usize];
    let lo = HEX_LUT[b[pct + 2] as usize];
    if (hi | lo) >= 0x10 {
      return Err("malformed percent-encoding");
    }
    out.extend_from_slice(&b[pos..pct]);
    out.push((hi << 4) | lo);
    pos = pct + 3;
    match memchr::memchr(b'%', &b[pos..]) {
      Some(rel) => pct = pos + rel,
      None => break,
    }
  }
  if pos < b.len() {
    out.extend_from_slice(&b[pos..]);
  }
  String::from_utf8(out).map(Cow::Owned).map_err(|_| "invalid UTF-8")
}

pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
  decode_percent_strict_cow(input).map(Cow::into_owned)
}

fn try_fast_sanitize_http_url(raw: &str) -> Option<String> {
  let (prefix_len, default_port) = if raw.starts_with("https://") {
    (8usize, b"443".as_slice())
  } else if raw.starts_with("http://") {
    (7usize, b"80".as_slice())
  } else {
    return None;
  };
  let bytes = raw.as_bytes();
  if !bytes.iter().all(|&b| SAFE_URL_BYTE[b as usize]) {
    return None;
  }
  let rest = &bytes[prefix_len..];
  let auth_end = memchr::memchr3(b'/', b'?', b'#', rest).unwrap_or(rest.len());
  if rest.get(auth_end) != Some(&b'/') {
    return None;
  }
  let auth = &rest[..auth_end];
  let at = memchr::memrchr(b'@', auth)?;
  let hostport = &auth[at + 1..];
  if hostport.is_empty() {
    return None;
  }
  let (host, port) = match memchr::memchr(b':', hostport) {
    Some(colon) => (&hostport[..colon], Some(&hostport[colon + 1..])),
    None => (hostport, None),
  };
  if host.is_empty() || host[0].is_ascii_digit() || !host.iter().all(|&b| LOWER_HOST_BYTE[b as usize]) {
    return None;
  }
  if let Some(p) = port {
    if p.is_empty() || p.len() > 5 || p == default_port || p[0] == b'0' || !p.iter().all(u8::is_ascii_digit) {
      return None;
    }
    let val: u32 = p.iter().fold(0u32, |acc, &d| acc * 10 + u32::from(d - b'0'));
    if val == 0 || val > u32::from(u16::MAX) {
      return None;
    }
  }
  let after_auth = &rest[auth_end..];
  let path_end = memchr::memchr2(b'?', b'#', after_auth).unwrap_or(after_auth.len());
  if has_dot_segment(&after_auth[..path_end]) {
    return None;
  }
  let mut out = String::with_capacity(raw.len() - (at + 1));
  out.push_str(&raw[..prefix_len]);
  out.push_str(&raw[prefix_len + at + 1..]);
  Some(out)
}

pub fn sanitize_url(raw: &str) -> String {
  if memchr::memchr(b'@', raw.as_bytes()).is_none() {
    return raw.to_owned();
  }
  if let Some(fast) = try_fast_sanitize_http_url(raw) {
    return fast;
  }
  Url::parse(raw).map_or_else(
    |_| {
      if let Some(s) = raw.find("://") {
        let rest = &raw[s + 3..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
          return format!("{}{}", &raw[..s + 3], &rest[at + 1..]);
        }
      }
      raw.to_owned()
    },
    sanitize_parsed_url_owned,
  )
}

pub(crate) fn resolve_url_with_base(raw: &str, base: Option<&Url>, params: &[(String, String)]) -> Result<Url, HttpError> {
  resolve_url_inner(raw, || Ok(base.map(Cow::Borrowed)), params)
}

pub(crate) fn normalize_method(mut s: String) -> String {
  let trimmed = s.trim();
  if trimmed.len() == s.len() {
    if s.bytes().any(|b| b.is_ascii_lowercase()) {
      s.make_ascii_uppercase();
    }
    s
  } else {
    trimmed.to_ascii_uppercase()
  }
}
