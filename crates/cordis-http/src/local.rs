use crate::body::{HttpRequestMeta, HttpResponse, ResponseBody};
use crate::error::HttpError;
use crate::headers::{HttpHeaders, is_valid_http_field_value};
use crate::url::sanitize_parsed_url;
use base64::{
  Engine as _,
  alphabet::STANDARD as BASE64_ALPHABET,
  engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use bytes::Bytes;
use std::borrow::Cow;
use url::Url;

const DATA_URL_BASE64: GeneralPurpose = GeneralPurpose::new(&BASE64_ALPHABET, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));

fn method_not_allowed(method: Cow<'static, str>, url: &Url) -> HttpResponse {
  let mut headers = HttpHeaders::new();
  headers.set_str("allow", "GET, HEAD");
  HttpResponse::empty(405, "Method Not Allowed").with_headers(headers).with_url(sanitize_parsed_url(url)).with_meta(HttpRequestMeta { method, url: String::new() })
}

fn body_too_large(actual: u64, max: usize) -> HttpError {
  HttpError::response_body_too_large(format!("response body ({actual} bytes) exceeds max_body_bytes ({max})"))
}

pub(crate) fn fetch_data_url(url: &Url, method: Cow<'static, str>, max_body: Option<usize>) -> Result<HttpResponse, HttpError> {
  let is_head = method.eq_ignore_ascii_case("HEAD");
  if !is_head && !method.eq_ignore_ascii_case("GET") {
    return Ok(method_not_allowed(method, url));
  }
  let raw = url.as_str();
  let rest = raw.get(5..).ok_or_else(|| HttpError::invalid_url("invalid data: URL"))?;
  let rest = memchr::memchr(b'#', rest.as_bytes()).map_or(rest, |i| &rest[..i]);
  let (meta_raw, data_raw) = rest.split_once(',').ok_or_else(|| HttpError::invalid_url("invalid data: URL: missing comma separator"))?;

  let mut meta = meta_raw.trim_ascii();
  let is_base64 = if let Some(semi) = meta.rfind(';') {
    if meta[semi + 1..].trim_ascii().eq_ignore_ascii_case("base64") {
      meta = meta[..semi].trim_ascii();
      true
    } else {
      false
    }
  } else {
    false
  };

  let content_type: Cow<'_, str> = if meta.is_empty() {
    Cow::Borrowed("text/plain;charset=US-ASCII")
  } else if meta.starts_with(';') {
    Cow::Owned(format!("text/plain{meta}"))
  } else {
    Cow::Borrowed(meta)
  };
  ensure!(is_valid_http_field_value(&content_type), HttpError::invalid_url("invalid media type in data: URL"));

  let decoded: Vec<u8> = if is_base64 {
    let pct_decoded: Cow<'_, [u8]> =
      if memchr::memchr(b'%', data_raw.as_bytes()).is_some() { percent_encoding::percent_decode_str(data_raw).collect::<Vec<u8>>().into() } else { Cow::Borrowed(data_raw.as_bytes()) };
    let clean: Cow<'_, [u8]> = if pct_decoded.iter().any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C)) {
      pct_decoded.iter().copied().filter(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C)).collect::<Vec<u8>>().into()
    } else {
      pct_decoded
    };
    if let Some(max) = max_body {
      let min_decoded = (clean.len() / 4).saturating_mul(3).saturating_sub(2);
      ensure!(min_decoded <= max, body_too_large(min_decoded as u64, max));
    }
    let bytes = DATA_URL_BASE64.decode(clean.as_ref()).map_err(|e| HttpError::decode_error(format!("invalid base64 in data: URL: {e}")))?;
    if let Some(max) = max_body {
      ensure!(bytes.len() <= max, body_too_large(bytes.len() as u64, max));
    }
    bytes
  } else {
    let mut out = Vec::with_capacity(data_raw.len().min(max_body.unwrap_or(data_raw.len()).min(64 * 1024)));
    for b in percent_encoding::percent_decode_str(data_raw) {
      if let Some(max) = max_body {
        ensure!(out.len() < max, body_too_large((out.len() + 1) as u64, max));
      }
      out.push(b);
    }
    out
  };

  let len = decoded.len();
  let mut headers = HttpHeaders::new();
  headers.set_str("content-type", &content_type);
  let mut len_buf = [0u8; 20];
  headers.set_str("content-length", std::str::from_utf8(cordis_integrity::ascii::fmt_u64(len as u64, &mut len_buf)).unwrap_or("0"));
  let body = if is_head { ResponseBody::empty() } else { ResponseBody::from_bytes(Bytes::from(decoded)) };
  let mut resp = HttpResponse::empty(200, "OK").with_headers(headers).with_url(sanitize_parsed_url(url)).with_meta(HttpRequestMeta { method, url: String::new() });
  resp.body = body;
  resp.body.set_declared_content_length(Some(len as u64));
  Ok(resp)
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn fetch_file_url(_url: &Url, _method: Cow<'static, str>, _root: &str, _max_body: Option<usize>) -> Result<HttpResponse, HttpError> {
  Err(HttpError::config_error("file: URLs are not supported on wasm32"))
}

#[cfg(not(target_arch = "wasm32"))]
fn lexical_normalize(path: &std::path::Path) -> std::path::PathBuf {
  use std::path::{Component, PathBuf};
  let mut out = PathBuf::new();
  for comp in path.components() {
    match comp {
      Component::CurDir => {}
      Component::ParentDir => {
        if !matches!(out.components().next_back(), None | Some(Component::RootDir | Component::Prefix(_))) {
          out.pop();
        }
      }
      other => out.push(other.as_os_str()),
    }
  }
  out
}

#[cfg(unix)]
const O_NONBLOCK: i32 = {
  #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
  {
    0x0004
  }
  #[cfg(any(target_os = "solaris", target_os = "illumos"))]
  {
    0x80
  }
  #[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "mips", target_arch = "mips32r6", target_arch = "mips64", target_arch = "mips64r6")))]
  {
    0x80
  }
  #[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "sparc", target_arch = "sparc64")))]
  {
    0x4000
  }
  #[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "solaris",
    target_os = "illumos",
    all(
      any(target_os = "linux", target_os = "android"),
      any(target_arch = "mips", target_arch = "mips32r6", target_arch = "mips64", target_arch = "mips64r6", target_arch = "sparc", target_arch = "sparc64")
    ),
  )))]
  {
    0x800
  }
};

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn fetch_file_url(url: &Url, method: Cow<'static, str>, root: &str, max_body: Option<usize>) -> Result<HttpResponse, HttpError> {
  use std::path::Path;
  use tokio::io::AsyncReadExt;

  let is_head = method.eq_ignore_ascii_case("HEAD");
  if !is_head && !method.eq_ignore_ascii_case("GET") {
    return Ok(method_not_allowed(method, url));
  }
  ensure!(matches!(url.host_str(), None | Some("") | Some("localhost")), HttpError::policy_denied(format!("file: URL with non-local host '{}' is blocked", url.host_str().unwrap_or(""))));
  ensure!(memchr::memchr(0, url.path().as_bytes()).is_none() && !url.path().contains("%00"), HttpError::policy_denied("file: URL must not contain NUL bytes"));

  let raw_path = url.to_file_path().map_err(|()| HttpError::invalid_url("invalid file: URL path"))?;
  ensure!(memchr::memchr(0, raw_path.as_os_str().as_encoded_bytes()).is_none(), HttpError::policy_denied("file: URL path must not contain NUL bytes"));

  let canon_root = tokio::fs::canonicalize(root).await.map_err(|e| HttpError::config_error(format!("invalid file_root '{root}': {e}")))?;
  let root_meta = tokio::fs::metadata(&canon_root).await.map_err(|e| HttpError::config_error(format!("invalid file_root '{root}': {e}")))?;
  ensure!(root_meta.is_dir(), HttpError::config_error(format!("file_root '{root}' is not a directory")));

  let lex_path = lexical_normalize(&raw_path);
  let raw_root_path = Path::new(root);
  let lex_root =
    if raw_root_path.is_absolute() { lexical_normalize(raw_root_path) } else { std::env::current_dir().map(|cwd| lexical_normalize(&cwd.join(raw_root_path))).unwrap_or_else(|_| canon_root.clone()) };
  ensure!(lex_path.starts_with(&canon_root) || lex_path.starts_with(&lex_root), HttpError::policy_denied("file: URL path escapes configured file_root"));

  let canon_path = match tokio::fs::canonicalize(&raw_path).await {
    Ok(p) => p,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Ok(HttpResponse::empty(404, "Not Found").with_url(sanitize_parsed_url(url)).with_meta(HttpRequestMeta { method, url: String::new() }));
    }
    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(HttpError::policy_denied(format!("permission denied for file: URL: {e}"))),
    Err(e) => return Err(HttpError::io_error(format!("file: URL I/O error: {e}"))),
  };
  ensure!(canon_path.starts_with(&canon_root), HttpError::policy_denied("file: URL path escapes configured file_root"));

  if let Ok(pre_meta) = tokio::fs::symlink_metadata(&canon_path).await {
    ensure!(pre_meta.is_file(), HttpError::policy_denied("file: URL must target a regular file"));
  }

  let mut open_opts = tokio::fs::OpenOptions::new();
  open_opts.read(true);
  #[cfg(unix)]
  open_opts.custom_flags(O_NONBLOCK);
  let file = match open_opts.open(&canon_path).await {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Ok(HttpResponse::empty(404, "Not Found").with_url(sanitize_parsed_url(url)).with_meta(HttpRequestMeta { method, url: String::new() }));
    }
    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(HttpError::policy_denied(format!("permission denied for file: URL: {e}"))),
    Err(e) => return Err(HttpError::io_error(format!("file: URL I/O error: {e}"))),
  };
  let meta = file.metadata().await.map_err(|e| HttpError::io_error(format!("file: URL metadata error: {e}")))?;
  ensure!(meta.is_file(), HttpError::policy_denied("file: URL must target a regular file"));

  let declared_len = meta.len();
  if let Some(max) = max_body {
    ensure!(declared_len <= max as u64, body_too_large(declared_len, max));
  }

  let body_bytes = if is_head {
    Bytes::new()
  } else {
    let mut buf = Vec::with_capacity((declared_len as usize).min(max_body.unwrap_or(usize::MAX)).min(4 * 1024 * 1024));
    if let Some(max) = max_body {
      file.take((max as u64).saturating_add(1)).read_to_end(&mut buf).await.map_err(|e| HttpError::io_error(format!("file: URL read error: {e}")))?;
      ensure!(buf.len() <= max, body_too_large(buf.len() as u64, max));
    } else {
      let mut file = file;
      file.read_to_end(&mut buf).await.map_err(|e| HttpError::io_error(format!("file: URL read error: {e}")))?;
    }
    Bytes::from(buf)
  };

  let final_len = if is_head { declared_len } else { body_bytes.len() as u64 };
  let mut headers = HttpHeaders::new();
  headers.set_str("content-type", crate::url::mime_type_for_path(canon_path.to_str().unwrap_or(url.path())));
  let mut len_buf = [0u8; 20];
  headers.set_str("content-length", std::str::from_utf8(cordis_integrity::ascii::fmt_u64(final_len, &mut len_buf)).unwrap_or("0"));
  let body = if is_head { ResponseBody::empty() } else { ResponseBody::from_bytes(body_bytes) };
  let mut resp = HttpResponse::empty(200, "OK").with_headers(headers).with_url(sanitize_parsed_url(url)).with_meta(HttpRequestMeta { method, url: String::new() });
  resp.body = body;
  resp.body.set_declared_content_length(Some(final_len));
  Ok(resp)
}
