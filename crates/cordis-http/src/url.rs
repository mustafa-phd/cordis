use std::borrow::Cow;

use serde::{Serialize, de::DeserializeOwned};
use url::Url;

use crate::error::HttpError;

pub fn mime_type_for_path(path: &str) -> &'static str {
  let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
  let Some((stem, ext)) = file.rsplit_once('.') else {
    return "application/octet-stream";
  };
  if stem.is_empty() || ext.is_empty() || ext.len() > 5 || !ext.is_ascii() {
    return "application/octet-stream";
  }
  let mut buf = [0u8; 5];
  for (dst, &b) in buf.iter_mut().zip(ext.as_bytes()) {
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
    if memchr::memchr(b'%', input.as_bytes()).is_none() {
      return Cow::Borrowed(input);
    }
    percent_encoding::percent_decode_str(input).decode_utf8_lossy()
  }
  pub fn sanitize_parsed_url(url: &Url) -> String { if url.username().is_empty() && url.password().is_none() { return url.as_str().to_owned(); } let mut c = url.clone(); let _ = (c.set_username(""), c.set_password(None)); c.into() }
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

pub fn resolve_url(raw: &str, base_url: Option<&str>, params: &[(String, String)]) -> Result<Url, HttpError> {
  let mut url = if let Some(b) = base_url
    && matches!(raw.as_bytes().first(), Some(b'/' | b'?' | b'#'))
  {
    let parsed_base = Url::parse(b).map_err(|e| HttpError::invalid_url(format!("invalid base_url: {e}")))?;
    parsed_base.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}")))?
  } else {
    match Url::parse(raw) {
      Ok(u) => u,
      Err(e1) => match base_url {
        Some(b) => {
          let parsed_base = Url::parse(b).map_err(|e| HttpError::invalid_url(format!("invalid base_url: {e}")))?;
          parsed_base.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}")))?
        }
        None => return Err(HttpError::invalid_url(format!("invalid URL '{raw}': {e1}"))),
      },
    }
  };
  if !params.is_empty() {
    url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
  }
  Ok(url)
}

pub fn decode_percent_strict(input: &str) -> Result<String, &'static str> {
  let b = input.as_bytes();
  let Some(first) = memchr::memchr(b'%', b) else {
    return Ok(input.to_owned());
  };
  let mut i = first;
  loop {
    if !b.get(i + 1).is_some_and(u8::is_ascii_hexdigit) || !b.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
      return Err("malformed percent-encoding");
    }
    i += 3;
    match memchr::memchr(b'%', &b[i..]) {
      Some(rel) => i += rel,
      None => break,
    }
  }
  percent_encoding::percent_decode_str(input).decode_utf8().map(Cow::into_owned).map_err(|_| "invalid UTF-8")
}

pub fn sanitize_url(raw: &str) -> String {
  if memchr::memchr(b'@', raw.as_bytes()).is_none() {
    return raw.to_owned();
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
  let mut url = if let Some(b) = base
    && matches!(raw.as_bytes().first(), Some(b'/' | b'?' | b'#'))
  {
    b.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}")))?
  } else {
    Url::parse(raw).or_else(|e1| match base {
      Some(b) => b.join(raw).map_err(|e| HttpError::invalid_url(format!("invalid relative URL: {e}"))),
      None => Err(HttpError::invalid_url(format!("invalid URL '{raw}': {e1}"))),
    })?
  };
  if !params.is_empty() {
    url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
  }
  Ok(url)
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
