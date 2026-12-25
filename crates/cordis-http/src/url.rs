use std::borrow::Cow;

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

pub fn mime_type_for_path(path: &str) -> &'static str {
  let bytes = path.as_bytes();
  let file_start = memchr::memrchr2(b'/', b'\\', bytes).map_or(0, |i| i + 1);
  let file = &bytes[file_start..];
  let Some(dot) = memchr::memrchr(b'.', file) else {
    return "application/octet-stream";
  };
  let ext = &file[dot + 1..];
  if dot == 0 || ext.is_empty() || ext.len() > 5 {
    return "application/octet-stream";
  }
  let mut buf = [0u8; 5];
  for (dst, &b) in buf.iter_mut().zip(ext) {
    if !b.is_ascii() {
      return "application/octet-stream";
    }
    *dst = b.to_ascii_lowercase();
  }
  match &buf[..ext.len()] {
    b"html" | b"htm" => "text/html; charset=utf-8",
    b"css" => "text/css; charset=utf-8",
    b"js" | b"mjs" => "text/javascript; charset=utf-8",
    b"json" => "application/json; charset=utf-8",
    b"txt" | b"md" | b"csv" | b"log" => "text/plain; charset=utf-8",
    b"xml" => "application/xml; charset=utf-8",
    b"svg" => "image/svg+xml",
    b"png" => "image/png",
    b"jpg" | b"jpeg" => "image/jpeg",
    b"gif" => "image/gif",
    b"webp" => "image/webp",
    b"ico" => "image/x-icon",
    b"woff2" => "font/woff2",
    b"wasm" => "application/wasm",
    b"pdf" => "application/pdf",
    _ => "application/octet-stream",
  }
}

crate::fwd_methods! {
  #[inline]
  pub fn decode_percent_lenient(input: &str) -> Cow<'_, str> {
    let b = input.as_bytes();
    let Some(first) = memchr::memchr(b'%', b) else {
      return Cow::Borrowed(input);
    };
    let mut out = Vec::with_capacity(b.len());
    let mut pos = 0usize;
    let mut pct = first;
    loop {
      out.extend_from_slice(&b[pos..pct]);
      if pct + 2 < b.len() {
        let hi = HEX_LUT[b[pct + 1] as usize];
        let lo = HEX_LUT[b[pct + 2] as usize];
        if (hi | lo) < 0x10 {
          out.push((hi << 4) | lo);
          pos = pct + 3;
        } else {
          out.push(b'%');
          pos = pct + 1;
        }
      } else {
        out.extend_from_slice(&b[pct..]);
        pos = b.len();
        break;
      }
      match memchr::memchr(b'%', &b[pos..]) {
        Some(rel) => pct = pos + rel,
        None => break,
      }
    }
    if pos < b.len() {
      out.extend_from_slice(&b[pos..]);
    }
    match String::from_utf8(out) {
      Ok(s) => Cow::Owned(s),
      Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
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
  pub(crate) fn check_redirect_scheme(method: &str, from_url: &str, next_url: &Url) -> Result<(), HttpError> { if matches!(next_url.scheme(), "http" | "https") { Ok(()) } else { Err(HttpError::redirect_error(method, from_url, format!("disallowed redirect scheme: {}", next_url.scheme()))) } }
}

fn resolve_url_inner<'a>(raw: &str, base: impl FnOnce() -> Result<Option<Cow<'a, Url>>, HttpError>, params: &[(String, String)]) -> Result<Url, HttpError> {
  let join = |b: &Url| b.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}")));
  let mut url = if matches!(raw.as_bytes().first(), Some(b'/' | b'?' | b'#')) {
    match base()? {
      Some(b) => join(&b)?,
      None => Url::parse(raw).map_err(|e| HttpError::invalid_url(format!("invalid URL '{raw}': {e}")))?,
    }
  } else {
    match Url::parse(raw) {
      Ok(u) => u,
      Err(e1) => match base()? {
        Some(b) => join(&b)?,
        None => return Err(HttpError::invalid_url(format!("invalid URL '{raw}': {e1}"))),
      },
    }
  };
  if !params.is_empty() {
    url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
  }
  Ok(url)
}

pub fn resolve_url(raw: &str, base_url: Option<&str>, params: &[(String, String)]) -> Result<Url, HttpError> {
  resolve_url_inner(raw, || base_url.map(|b| Url::parse(b).map(Cow::Owned).map_err(|e| HttpError::invalid_url(format!("invalid base_url: {e}")))).transpose(), params)
}

pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
  let b = input.as_bytes();
  let Some(first) = memchr::memchr(b'%', b) else {
    return Ok(input.to_owned());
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
  String::from_utf8(out).map_err(|_| "invalid UTF-8")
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
  if !bytes.iter().all(|&b| b > 0x20 && b < 0x7F && b != b'\\' && b != b'<' && b != b'>' && b != b'"' && b != b'`' && b != b'{' && b != b'}') {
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
  if host.is_empty() || !host.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.') {
    return None;
  }
  if host.first().is_some_and(u8::is_ascii_digit) {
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
  let path = &after_auth[..path_end];
  if path.windows(2).any(|w| w == b"/." || w == b"..") {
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
