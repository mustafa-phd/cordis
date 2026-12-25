use alloc::string::String;

const HTTP_TOKEN_LUT: [bool; 256] = {
  let mut t = [false; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    t[i] = b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
    i += 1;
  }
  t
};

const HTTP_FIELD_VAL_LUT: [bool; 256] = {
  let mut t = [false; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    t[i] = b == b'\t' || (b >= 0x20 && b != 0x7F);
    i += 1;
  }
  t
};

/// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
#[inline]
pub fn is_valid_http_token(s: &str) -> bool {
  !s.is_empty() && s.as_bytes().iter().all(|&b| HTTP_TOKEN_LUT[b as usize])
}

/// Returns `true` if `value` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`),
/// allowing HTAB (`0x09`), `0x20..=0x7E`, and `>= 0x80` while rejecting C0 controls (`0x00..=0x08`, `0x0A..=0x1F`) and DEL (`0x7F`).
#[inline]
pub fn is_valid_http_field_value(value: &str) -> bool {
  value.as_bytes().iter().all(|&b| HTTP_FIELD_VAL_LUT[b as usize])
}

fn cmp_ascii_lower(cand: &str, input: &str) -> core::cmp::Ordering {
  for (&a, &b) in cand.as_bytes().iter().zip(input.as_bytes()) {
    match a.cmp(&b.to_ascii_lowercase()) {
      core::cmp::Ordering::Equal => {}
      ord => return ord,
    }
  }
  cand.len().cmp(&input.len())
}

pub(crate) fn lookup_sorted(s: &str, allowed: &[&'static str]) -> Option<&'static str> {
  allowed.binary_search_by(|cand| cmp_ascii_lower(cand, s)).ok().map(|i| allowed[i])
}

#[inline]
pub(crate) fn is_protocol_relative(t: &str) -> bool {
  let b = t.as_bytes();
  let Some(&first) = b.first() else { return false };
  if !matches!(first, b'/' | b'\\' | b'\t' | b'\n' | b'\r') {
    return false;
  }
  let mut it = b.iter().copied().filter(|c| !matches!(c, b'\t' | b'\n' | b'\r'));
  matches!((it.next(), it.next()), (Some(b'/' | b'\\'), Some(b'/' | b'\\')))
}

pub(crate) fn is_same_origin_path(url: &str) -> bool {
  url.starts_with('/') && !url.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\') && !is_protocol_relative(url)
}

pub(crate) fn allowlisted_preload_as(as_type: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &["audio", "fetch", "font", "image", "style", "track", "video"];
  lookup_sorted(as_type, ALLOWED)
}

pub(crate) fn allowlisted_crossorigin(co: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &["", "anonymous", "use-credentials"];
  lookup_sorted(co, ALLOWED)
}

fn is_valid_link_header_target(url: &str) -> bool {
  is_same_origin_path(url) && is_valid_http_field_value(url) && !url.bytes().any(|b| matches!(b, b'<' | b'>' | b',' | b';' | b'"'))
}

/// Formats an RFC 8288 HTTP `Link` preload header value for a same-origin stylesheet, modulepreload, or preload asset.
///
/// Rejects unsafe, cross-origin, protocol-relative, or header-injectable target URLs and non-allowlisted parameters.
pub fn format_link_header(href: &str, rel: &str, as_type: Option<&str>, crossorigin: Option<&str>) -> Option<String> {
  let href = href.trim();
  if !is_valid_link_header_target(href) {
    return None;
  }
  let rel = rel.trim();
  let (out_rel, out_as) = if rel.eq_ignore_ascii_case("stylesheet") {
    ("preload", Some("style"))
  } else if rel.eq_ignore_ascii_case("modulepreload") {
    ("modulepreload", None)
  } else if rel.eq_ignore_ascii_case("preload") {
    ("preload", Some(allowlisted_preload_as(as_type?.trim())?))
  } else {
    return None;
  };
  let out_co = match crossorigin {
    None => None,
    Some(co) => Some(allowlisted_crossorigin(co.trim())?),
  };
  let mut out = String::with_capacity(href.len() + 32);
  out.push('<');
  out.push_str(href);
  out.push_str(">; rel=");
  out.push_str(out_rel);
  if let Some(a) = out_as {
    out.push_str("; as=");
    out.push_str(a);
  }
  if let Some(co) = out_co {
    out.push_str("; crossorigin");
    if !co.is_empty() {
      out.push('=');
      out.push_str(co);
    }
  }
  Some(out)
}
