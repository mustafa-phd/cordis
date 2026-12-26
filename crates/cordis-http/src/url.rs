use std::borrow::Cow;
use std::cell::{Cell, RefCell};

use serde::{Serialize, de::DeserializeOwned};
use url::Url;

use crate::error::HttpError;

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
const SAFE_URL_BYTE: [bool; 256] = byte_table!(|b| b >= 0x21 && b < 0x7F && !matches!(b, b'\\' | b'<' | b'>' | b'"' | b'`' | b'{' | b'}'));
const LOWER_HOST_BYTE: [bool; 256] = byte_table!(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'));
const SIMPLE_PATH_BYTE: [bool; 256] = byte_table!(|b| b >= 0x21 && b < 0x7F && !matches!(b, b'?' | b'#' | b'\\' | b'%' | b'<' | b'>' | b'"' | b'`' | b'{' | b'}'));

fwd_methods! {
  #[inline]
  pub fn mime_type_for_path(path: &str) -> &'static str => {
    let (b, len) = (path.as_bytes(), path.len());
    bail_if!(len < 3, "application/octet-stream");
    let (mut i, min_dot, mut dot) = (len, len.saturating_sub(6), usize::MAX);
    while i > min_dot {
      i -= 1;
      if b[i] == b'.' { dot = i; break; }
      bail_if!(matches!(b[i], b'/' | b'\\'), "application/octet-stream");
    }
    bail_if!(dot == usize::MAX || dot == 0 || dot + 2 > len || matches!(b[dot - 1], b'/' | b'\\'), "application/octet-stream");
    let ext = &b[dot + 1..];
    let mut low = [0u8; 5];
    low.iter_mut().zip(ext).for_each(|(dst, &c)| *dst = c.to_ascii_lowercase());
    match &low[..ext.len()] {
      b"html" | b"htm" => "text/html; charset=utf-8", b"css" => "text/css; charset=utf-8", b"js" | b"mjs" => "text/javascript; charset=utf-8",
      b"json" => "application/json; charset=utf-8", b"txt" | b"md" | b"csv" | b"log" => "text/plain; charset=utf-8", b"xml" => "application/xml; charset=utf-8",
      b"svg" => "image/svg+xml", b"png" => "image/png", b"jpg" | b"jpeg" => "image/jpeg", b"gif" => "image/gif", b"webp" => "image/webp",
      b"ico" => "image/x-icon", b"woff2" => "font/woff2", b"wasm" => "application/wasm", b"pdf" => "application/pdf", _ => "application/octet-stream",
    }
  };
  #[inline(always)]
  fn hex_byte(b: &[u8], pos: usize) -> Option<u8> => { bail_if!(pos + 2 >= b.len(), None); Some((cordis_integrity::hex_nibble(b[pos + 1])? << 4) | cordis_integrity::hex_nibble(b[pos + 2])?) };
  #[cold]
  fn decode_percent_lenient_long(b: &[u8], input: &str, pct: usize, first_byte: u8) -> Cow<'static, str> => {
    let mut out = Vec::with_capacity(b.len() - 2);
    out.extend_from_slice(&b[..pct]);
    out.push(first_byte);
    out.extend(percent_encoding::percent_decode_str(&input[pct + 3..]));
    Cow::Owned(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
  };
  #[inline]
  pub fn decode_percent_lenient(input: &str) -> Cow<'_, str> => {
    let b = input.as_bytes();
    let mut scan = 0usize;
    let (pct, first_byte) = loop {
      let Some(rel) = memchr::memchr(b'%', &b[scan..]) else { return Cow::Borrowed(input) };
      let p = scan + rel;
      if let Some(decoded) = hex_byte(b, p) {
        break (p, decoded);
      }
      scan = p + 1;
    };
    if b.len() > 128 {
      return decode_percent_lenient_long(b, input, pct, first_byte);
    }
    let mut buf = [0u8; 128];
    buf[..pct].copy_from_slice(&b[..pct]);
    buf[pct] = first_byte;
    let (mut w, mut pos) = (pct + 1, pct + 3);
    while pos < b.len() {
      let c = b[pos];
      if c == b'%'
        && let Some(decoded) = hex_byte(b, pos)
      {
        buf[w] = decoded;
        w += 1;
        pos += 3;
        continue;
      }
      buf[w] = c;
      w += 1;
      pos += 1;
    }
    let decoded = &buf[..w];
    Cow::Owned(std::str::from_utf8(decoded).map_or_else(|_| String::from_utf8_lossy(decoded).into_owned(), str::to_owned))
  };
  pub fn to_postcard_bytes[T: Serialize + ?Sized](v: &T) -> Result<Vec<u8>, HttpError> => cordis_integrity::codec::encode_postcard(v).map_err(|e| HttpError::decode_error(format!("postcard serialize: {e}")));
  pub fn from_postcard_bytes[T: DeserializeOwned](b: &[u8]) -> Result<T, HttpError> => cordis_integrity::codec::decode_postcard(b).map_err(|e| HttpError::decode_error(format!("postcard deserialize: {e}")));
  pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> => decode_percent_strict_cow(input).map(Cow::into_owned);
  pub fn resolve_url(raw: &str, base_url: Option<&str>, params: &[(String, String)]) -> Result<Url, HttpError> => resolve_url_inner(raw, || base_url.map(|b| parse_base_url_cached(b).map(Cow::Owned)).transpose(), params);
  pub(crate) fn resolve_url_with_base(raw: &str, base: Option<&Url>, params: &[(String, String)]) -> Result<Url, HttpError> => resolve_url_inner(raw, || Ok(base.map(Cow::Borrowed)), params);
  #[inline] fn has_dot_segment(path: &[u8]) -> bool => memchr::memchr_iter(b'.', path).any(|i| i > 0 && matches!(path[i - 1], b'/' | b'.'));
  pub(crate) fn normalize_method(mut s: String) -> String => { let trimmed = s.trim(); if trimmed.len() == s.len() { s.make_ascii_uppercase(); s } else { trimmed.to_ascii_uppercase() } };
  pub(crate) fn sanitize_parsed_url_owned(mut url: Url) -> String => { if !url.username().is_empty() || url.password().is_some() { let _ = (url.set_username(""), url.set_password(None)); } url.into() };
  pub(crate) fn check_redirect_scheme(method: &str, from_url: &Url, next_url: &Url) -> Result<(), HttpError> => { ensure!(matches!(next_url.scheme(), "http" | "https"), HttpError::redirect_error(method, from_url.as_str(), format!("disallowed redirect scheme: {}", next_url.scheme()))); ensure!(!(from_url.scheme().eq_ignore_ascii_case("https") && next_url.scheme().eq_ignore_ascii_case("http")), HttpError::redirect_error(method, from_url.as_str(), "HTTPS to HTTP downgrade redirect blocked")); Ok(()) };
  #[inline]
  fn join_fast(base: &Url, raw: &str) -> Result<Url, HttpError> => {
    let b = raw.as_bytes();
    if b.first() == Some(&b'/') && b.get(1) != Some(&b'/') && matches!(base.scheme(), "http" | "https") && b.iter().all(|&c| SIMPLE_PATH_BYTE[c as usize]) && !has_dot_segment(b) {
      let mut u = base.clone();
      if u.query().is_some() { u.set_query(None); }
      if u.fragment().is_some() { u.set_fragment(None); }
      u.set_path(raw);
      return Ok(u);
    }
    base.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}")))
  };
  fn parse_base_url_cached(raw: &str) -> Result<Url, HttpError> => { thread_local! { static TLS_BASE_URL: TlsSlotCache<Url, 4> = TlsSlotCache::new(); } TLS_BASE_URL.with(|c| c.get_or_try_insert(raw, || Url::parse(raw).map_err(|e| HttpError::invalid_url(format!("invalid base_url: {e}"))))) };
}
pub fn sanitize_parsed_url(url: &Url) -> String {
  bail_if!(url.username().is_empty() && url.password().is_none(), url.as_str().to_owned());
  let (s, after_scheme) = (url.as_str(), url.scheme().len() + 3);
  let userinfo_len = url.username().len() + url.password().map_or(0, |p| 1 + p.len());
  if s.as_bytes().get(url.scheme().len()..after_scheme) == Some(b"://") && s.as_bytes().get(after_scheme + userinfo_len) == Some(&b'@') {
    let mut out = String::with_capacity(s.len() - userinfo_len - 1);
    out.push_str(&s[..after_scheme]);
    out.push_str(&s[after_scheme + userinfo_len + 1..]);
    return out;
  }
  sanitize_parsed_url_owned(url.clone())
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
  fwd_methods! {
    pub(crate) fn new() -> Self => Self { slots: RefCell::new(std::array::from_fn(|_| (String::new(), None))), idx: Cell::new(0) };
    #[inline] pub(crate) fn get_with[R](&self, key: &str, f: impl FnMut(&V) -> R) -> Option<R> => self.slots.borrow().iter().find(|(k, _)| k.as_str() == key).and_then(|(_, v)| v.as_ref()).map(f);
    #[inline] pub(crate) fn insert(&self, key: &str, val: V) => { let cur = self.idx.get(); self.idx.set((cur + 1) % N); self.slots.borrow_mut()[cur] = (key.to_owned(), Some(val)); };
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

pub(crate) fn decode_percent_strict_cow(input: &str) -> Result<Cow<'_, str>, &'static str> {
  let b = input.as_bytes();
  let Some(mut pct) = memchr::memchr(b'%', b) else { return Ok(Cow::Borrowed(input)) };
  let (mut out, mut pos) = (Vec::with_capacity(b.len().saturating_sub(2)), 0usize);
  loop {
    let byte = hex_byte(b, pct).ok_or("malformed percent-encoding")?;
    out.extend_from_slice(&b[pos..pct]);
    out.push(byte);
    pos = pct + 3;
    match memchr::memchr(b'%', &b[pos..]) {
      Some(rel) => pct = pos + rel,
      None => break,
    }
  }
  out.extend_from_slice(&b[pos..]);
  String::from_utf8(out).map(Cow::Owned).map_err(|_| "invalid UTF-8")
}

fn try_fast_sanitize_http_url(raw: &str) -> Option<String> {
  let (prefix_len, default_port) = if raw.starts_with("https://") {
    (8, b"443".as_slice())
  } else if raw.starts_with("http://") {
    (7, b"80".as_slice())
  } else {
    return None;
  };
  let bytes = raw.as_bytes();
  bail_if!(!bytes.iter().all(|&b| SAFE_URL_BYTE[b as usize]), None);
  let rest = &bytes[prefix_len..];
  let auth_end = memchr::memchr3(b'/', b'?', b'#', rest).unwrap_or(rest.len());
  bail_if!(rest.get(auth_end) != Some(&b'/'), None);
  let auth = &rest[..auth_end];
  let at = memchr::memrchr(b'@', auth)?;
  let hostport = &auth[at + 1..];
  let (host, port) = memchr::memchr(b':', hostport).map_or((hostport, None), |c| (&hostport[..c], Some(&hostport[c + 1..])));
  bail_if!(host.is_empty() || host[0].is_ascii_digit() || !host.iter().all(|&b| LOWER_HOST_BYTE[b as usize]), None);
  if let Some(p) = port {
    bail_if!(p.is_empty() || p.len() > 5 || p == default_port || p[0] == b'0' || !p.iter().all(u8::is_ascii_digit), None);
    let val: u32 = p.iter().fold(0, |acc, &d| acc * 10 + u32::from(d - b'0'));
    bail_if!(val == 0 || val > u32::from(u16::MAX), None);
  }
  let after_auth = &rest[auth_end..];
  bail_if!(has_dot_segment(&after_auth[..memchr::memchr2(b'?', b'#', after_auth).unwrap_or(after_auth.len())]), None);
  let mut out = String::with_capacity(raw.len() - at - 1);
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
