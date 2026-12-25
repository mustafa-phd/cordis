use alloc::string::String;
pub use cordis_integrity::{is_valid_http_field_value, is_valid_http_token};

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
