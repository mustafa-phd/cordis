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

fn guard_get_or_head(method: Cow<'static, str>, url: &Url) -> Result<(bool, Cow<'static, str>), Box<HttpResponse>> {
  let is_head = method.eq_ignore_ascii_case("HEAD");
  if is_head || method.eq_ignore_ascii_case("GET") {
    Ok((is_head, method))
  } else {
    let mut headers = HttpHeaders::new();
    headers.set_str("allow", "GET, HEAD");
    Err(Box::new(HttpResponse::empty(405, "Method Not Allowed").with_headers(headers).with_url(sanitize_parsed_url(url)).with_meta(HttpRequestMeta { method, url: String::new() })))
  }
}

fn build_ok_response(url: &Url, method: Cow<'static, str>, content_type: &str, content_len: u64, body_bytes: Option<Bytes>) -> HttpResponse {
  let mut headers = HttpHeaders::new();
  headers.set_str("content-type", content_type);
  let mut len_buf = [0u8; 20];
  headers.set_str("content-length", std::str::from_utf8(cordis_integrity::ascii::fmt_u64(content_len, &mut len_buf)).unwrap_or("0"));
  let mut resp = HttpResponse::empty(200, "OK").with_headers(headers).with_url(sanitize_parsed_url(url)).with_meta(HttpRequestMeta { method, url: String::new() });
  resp.body = match body_bytes {
    Some(bytes) => ResponseBody::from_bytes(bytes),
    None => ResponseBody::empty(),
  };
  resp.body.set_declared_content_length(Some(content_len));
  resp
}

fn body_too_large(actual: u64, max: usize) -> HttpError {
  HttpError::response_body_too_large(format!("response body ({actual} bytes) exceeds max_body_bytes ({max})"))
}

pub(crate) fn fetch_data_url(url: &Url, method: Cow<'static, str>, max_body: Option<usize>) -> Result<HttpResponse, HttpError> {
  let (is_head, method) = match guard_get_or_head(method, url) {
    Ok(allowed) => allowed,
    Err(resp) => return Ok(*resp),
  };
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
      if memchr::memchr(b'%', data_raw.as_bytes()).is_some() { crate::url::percent_decode_bytes(data_raw.as_bytes()).collect::<Vec<u8>>().into() } else { Cow::Borrowed(data_raw.as_bytes()) };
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
    for b in crate::url::percent_decode_bytes(data_raw.as_bytes()) {
      if let Some(max) = max_body {
        ensure!(out.len() < max, body_too_large((out.len() + 1) as u64, max));
      }
      out.push(b);
    }
    out
  };

  let len = decoded.len() as u64;
  Ok(build_ok_response(url, method, &content_type, len, (!is_head).then(|| Bytes::from(decoded))))
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn fetch_file_url(_url: &Url, _method: Cow<'static, str>, _root: &str, _max_body: Option<usize>) -> Result<HttpResponse, HttpError> {
  Err(HttpError::config_error("file: URLs are not supported on wasm32"))
}

#[cfg(not(target_arch = "wasm32"))]
enum FileReadOutcome {
  Ok { len: u64, body: Option<Bytes> },
  NotFound,
}

#[cfg(not(target_arch = "wasm32"))]
fn map_confinement_io_error(err: &std::io::Error) -> Result<FileReadOutcome, HttpError> {
  if err.kind() == std::io::ErrorKind::NotFound {
    Ok(FileReadOutcome::NotFound)
  } else if cordis_integrity::fs_confinement::is_eloop(err) || matches!(err.kind(), std::io::ErrorKind::InvalidInput | std::io::ErrorKind::PermissionDenied) {
    Err(HttpError::policy_denied(format!("file: URL must target a regular file: {err}")))
  } else {
    Err(HttpError::io_error(format!("file: URL I/O error: {err}")))
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn fetch_file_url(url: &Url, method: Cow<'static, str>, root: &str, max_body: Option<usize>) -> Result<HttpResponse, HttpError> {
  use cordis_integrity::fs_confinement::{BoundedReadError, has_trailing_separator, open_ambient_nofollow, open_regular_file_in_dir, read_bounded_file_into, split_anchor_comps, walk_dirs_nofollow};
  use std::path::PathBuf;

  let (is_head, method) = match guard_get_or_head(method, url) {
    Ok(allowed) => allowed,
    Err(resp) => return Ok(*resp),
  };
  ensure!(matches!(url.host_str(), None | Some("") | Some("localhost")), HttpError::policy_denied(format!("file: URL with non-local host '{}' is blocked", url.host_str().unwrap_or(""))));
  ensure!(memchr::memchr(0, url.path().as_bytes()).is_none() && !url.path().contains("%00"), HttpError::policy_denied("file: URL must not contain NUL bytes"));

  let raw_path = url.to_file_path().map_err(|()| HttpError::invalid_url("invalid file: URL path"))?;
  ensure!(memchr::memchr(0, raw_path.as_os_str().as_encoded_bytes()).is_none(), HttpError::policy_denied("file: URL path must not contain NUL bytes"));

  let root_owned = root.to_owned();
  let path_owned = raw_path.clone();
  let outcome = tokio::task::spawn_blocking(move || -> Result<FileReadOutcome, HttpError> {
    let raw_root = PathBuf::from(&root_owned);
    let abs_root = if raw_root.is_absolute() { raw_root } else { std::env::current_dir().map_err(|e| HttpError::config_error(format!("invalid file_root '{root_owned}': {e}")))?.join(raw_root) };
    let (root_base, root_comps) = split_anchor_comps(&abs_root, true, "file_root cannot be empty").map_err(|e| HttpError::config_error(format!("invalid file_root '{root_owned}': {e}")))?;
    let root_dir = open_ambient_nofollow(&abs_root, true, None).map_err(|e| HttpError::config_error(format!("invalid file_root '{root_owned}': {e}")))?;
    let (path_base, path_comps) =
      split_anchor_comps(&path_owned, true, "file: URL path cannot be empty").map_err(|e| HttpError::policy_denied(format!("file: URL path escapes configured file_root: {e}")))?;
    ensure!(path_base == root_base && path_comps.starts_with(&root_comps), HttpError::policy_denied("file: URL path escapes configured file_root"));
    ensure!(!has_trailing_separator(&path_owned), HttpError::policy_denied("file: URL must target a regular file"));
    let Some((&leaf, parent_dirs)) = path_comps[root_comps.len()..].split_last() else {
      return Err(HttpError::policy_denied("file: URL must target a regular file"));
    };
    let parent_dir = match walk_dirs_nofollow(root_dir, parent_dirs, None) {
      Ok(dir) => dir,
      Err(e) => return map_confinement_io_error(&e),
    };
    let file = match open_regular_file_in_dir(&parent_dir, leaf, false) {
      Ok(f) => f,
      Err(e) => return map_confinement_io_error(&e),
    };
    if is_head {
      let meta = file.metadata().map_err(|e| HttpError::io_error(format!("file: URL metadata error: {e}")))?;
      ensure!(meta.is_file(), HttpError::policy_denied("file: URL must target a regular file"));
      let len = meta.len();
      if let Some(max) = max_body {
        ensure!(len <= max as u64, body_too_large(len, max));
      }
      return Ok(FileReadOutcome::Ok { len, body: None });
    }
    let mut buf = Vec::new();
    match read_bounded_file_into(file, max_body.unwrap_or(usize::MAX), &mut buf) {
      Ok(()) => Ok(FileReadOutcome::Ok { len: buf.len() as u64, body: Some(Bytes::from(buf)) }),
      Err(BoundedReadError::TooLarge(actual)) => Err(body_too_large(actual as u64, max_body.unwrap_or(usize::MAX))),
      Err(BoundedReadError::Io(e)) => Err(HttpError::io_error(format!("file: URL read error: {e}"))),
    }
  })
  .await
  .map_err(|e| HttpError::io_error(format!("file: URL blocking task error: {e}")))??;

  match outcome {
    FileReadOutcome::NotFound => Ok(HttpResponse::empty(404, "Not Found").with_url(sanitize_parsed_url(url)).with_meta(HttpRequestMeta { method, url: String::new() })),
    FileReadOutcome::Ok { len, body } => {
      let content_type = crate::url::mime_type_for_path(raw_path.to_str().unwrap_or(url.path()));
      Ok(build_ok_response(url, method, content_type, len, body))
    }
  }
}
