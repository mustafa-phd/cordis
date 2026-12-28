use alloc::string::String;
pub use cordis_integrity::{is_valid_http_field_value, is_valid_http_token};
#[cfg(feature = "runtime")]
#[inline]
pub(crate) fn ascii_lower_stack<'a, const N: usize>(s: &str, buf: &'a mut [u8; N]) -> Option<&'a str> {
  if s.len() > N {
    return None;
  }
  buf.iter_mut().zip(s.as_bytes()).for_each(|(d, &b)| *d = b.to_ascii_lowercase());
  core::str::from_utf8(&buf[..s.len()]).ok()
}
#[inline]
pub(crate) fn lookup_sorted(s: &str, allowed: &[&'static str]) -> Option<&'static str> {
  allowed.binary_search_by(|cand| cand.as_bytes().iter().copied().cmp(s.as_bytes().iter().map(u8::to_ascii_lowercase))).ok().map(|i| allowed[i])
}
#[inline]
pub(crate) fn is_protocol_relative(s: &str) -> bool {
  let b = s.as_bytes();
  if !b.first().is_some_and(|c| matches!(c, b'/' | b'\\' | b'\t' | b'\n' | b'\r')) {
    return false;
  }
  let mut it = b.iter().copied().filter(|c| !matches!(c, b'\t' | b'\n' | b'\r'));
  matches!((it.next(), it.next()), (Some(b'/' | b'\\'), Some(b'/' | b'\\')))
}
#[inline]
pub(crate) fn is_same_origin_path(s: &str) -> bool {
  s.starts_with('/') && !s.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\') && !is_protocol_relative(s)
}
const PRELOAD_AS_TYPES: &[&str] = &["audio", "fetch", "font", "image", "script", "style", "track", "video"];
#[inline]
fn is_valid_link_href(href: &str) -> bool {
  is_same_origin_path(href) && is_valid_http_field_value(href) && !href.bytes().any(|b| matches!(b, b'<' | b'>' | b',' | b';' | b'"'))
}
pub(crate) fn allowlisted_preload_params(as_type: Option<&str>, crossorigin: Option<&str>) -> Option<(Option<&'static str>, Option<&'static str>)> {
  Some((
    as_type.map(|a| lookup_sorted(a.trim(), PRELOAD_AS_TYPES).ok_or(())).transpose().ok()?,
    crossorigin.map(|c| lookup_sorted(c.trim(), &["", "anonymous", "use-credentials"]).ok_or(())).transpose().ok()?,
  ))
}
/// Formats an RFC 8288 HTTP `Link` preload header value for a same-origin stylesheet, modulepreload, or preload asset.
///
/// Rejects unsafe, cross-origin, protocol-relative, or header-injectable target URLs and non-allowlisted parameters.
pub fn format_link_header(href: &str, rel: &str, as_type: Option<&str>, crossorigin: Option<&str>) -> Option<String> {
  let (href, rel) = (href.trim(), rel.trim());
  if !is_valid_link_href(href) {
    return None;
  }
  let (out_rel, need_as, fixed_as) = match () {
    _ if rel.eq_ignore_ascii_case("stylesheet") => ("preload", false, Some("style")),
    _ if rel.eq_ignore_ascii_case("modulepreload") => ("modulepreload", false, None),
    _ if rel.eq_ignore_ascii_case("preload") => ("preload", true, None),
    _ => return None,
  };
  let (parsed_as, out_co) = allowlisted_preload_params(if need_as { Some(as_type?) } else { None }, crossorigin)?;
  let mut out = String::with_capacity(href.len() + 32);
  out.extend(["<", href, ">; rel=", out_rel]);
  if let Some(a) = fixed_as.or(parsed_as) {
    out.extend(["; as=", a]);
  }
  if let Some(co) = out_co {
    out.extend(["; crossorigin", if co.is_empty() { "" } else { "=" }, co]);
  }
  Some(out)
}
/// Validates that `hdr` is a canonical RFC 8288 same-origin `Link` header matching [`format_link_header`].
#[cfg(feature = "runtime")]
pub(crate) fn is_valid_same_origin_link_header(hdr: &str) -> bool {
  let Some(rest) = hdr.strip_prefix('<') else { return false };
  let Some(gt) = rest.find('>') else { return false };
  let href = &rest[..gt];
  if href != href.trim() || !is_valid_link_href(href) {
    return false;
  }
  let Some(params) = rest[gt + 1..].strip_prefix("; rel=") else { return false };
  let tail = if let Some(after) = params.strip_prefix("preload; as=") {
    let (as_val, tail) = after.split_once(';').map_or((after, ""), |(a, t)| (a, t));
    if PRELOAD_AS_TYPES.binary_search(&as_val).is_err() {
      return false;
    }
    if tail.is_empty() { "" } else { tail.strip_prefix(' ').unwrap_or("\0") }
  } else if let Some(after) = params.strip_prefix("modulepreload") {
    if after.is_empty() { "" } else { after.strip_prefix("; ").unwrap_or("\0") }
  } else {
    return false;
  };
  matches!(tail, "" | "crossorigin" | "crossorigin=anonymous" | "crossorigin=use-credentials")
}
/// Returns `true` if `user_agent` identifies an HTML-limited search crawler or social/link-preview bot
/// that should receive in-order SSR HTML rather than JS-driven out-of-order streaming chunks.
///
/// Performs a single-pass, zero-allocation, zero-regex ASCII case-insensitive scan.
pub fn is_html_limited_bot(user_agent: &str) -> bool {
  let b = user_agent.as_bytes();
  if b.len() < 4 {
    return false;
  }
  #[inline(always)]
  fn has(s: &[u8], rest: &[u8]) -> bool {
    s.get(..rest.len()).is_some_and(|w| w.eq_ignore_ascii_case(rest))
  }
  for i in 0..=b.len() - 4 {
    let t = &b[i + 2..];
    let hit = match (b[i].to_ascii_lowercase(), b[i + 1].to_ascii_lowercase()) {
      (b'a', b'd') => has(t, b"sbot-google") || has(t, b"idxbot"),
      (b'a', b'm') => has(t, b"azonbot"),
      (b'a', b'n') => has(t, b"thropic-ai"),
      (b'a', b'p') => has(t, b"plebot"),
      (b'b', b'a') => has(t, b"iduspider"),
      (b'b', b'i') => has(t, b"ngbot") || has(t, b"ngpreview") || has(t, b"tlybot") || has(t, b"trix link preview"),
      (b'b', b'y') => has(t, b"tespider"),
      (b'c', b'h') => has(t, b"atgpt-user") || has(t, b"rome-lighthouse"),
      (b'c', b'l') => has(t, b"audebot"),
      (b'd', b'i') => has(t, b"scordbot"),
      (b'd', b'u') => has(t, b"ckduckbot"),
      (b'e', b'm') => has(t, b"bedly"),
      (b'e', b'x') => has(t, b"abot"),
      (b'f', b'a') => has(t, b"ce") && (has(&t[2..], b"bot") || (has(&t[2..], b"book") && (has(&t[6..], b"externalhit") || has(&t[6..], b"catalog")))),
      (b'f', b'l') => has(t, b"ipboard"),
      (b'g', b'o') => has(t, b"ogle") && (has(&t[4..], b"bot") || has(&t[4..], b"-inspectiontool") || has(&t[4..], b"other") || has(&t[4..], b"weblight")),
      (b'g', b'p') => has(t, b"tbot"),
      (b'i', b'a') => has(t, b"_archiver"),
      (b'l', b'i') => has(t, b"nkedinbot"),
      (b'm', b'e') => has(t, b"diapartners-google") || has(t, b"ta-externalagent"),
      (b'm', b's') => has(t, b"nbot"),
      (b'n', b'u') => has(t, b"zzel"),
      (b'o', b'a') => has(t, b"i-searchbot"),
      (b'o', b'u') => has(t, b"tbrain"),
      (b'p', b'e') => has(t, b"rplexitybot") || has(t, b"talbot"),
      (b'p', b'i') => has(t, b"nterest"),
      (b'q', b'u') => has(t, b"ora link preview"),
      (b'q', b'w') => has(t, b"antify"),
      (b'r', b'e') => has(t, b"dditbot"),
      (b'r', b'o') => has(t, b"gerbot"),
      (b's', b'e') => has(t, b"znambot"),
      (b's', b'h') => has(t, b"owyoubot"),
      (b's', b'k') => has(t, b"ypeuripreview"),
      (b's', b'l') => has(t, b"ackbot") || has(t, b"urp"),
      (b's', b'o') => has(t, b"gou"),
      (b's', b't') => has(t, b"orebot-google"),
      (b't', b'e') => has(t, b"legrambot"),
      (b't', b'u') => has(t, b"mblr"),
      (b't', b'w') => has(t, b"itterbot"),
      (b'v', b'k') => has(t, b"share"),
      (b'w', b'3') => has(t, b"c_validator"),
      (b'w', b'h') => has(t, b"atsapp"),
      (b'x', b'i') => has(t, b"ng-contenttabreceiver"),
      (b'y', b'a') => has(t, b"ndex"),
      (b'y', b'e') => has(t, b"ti"),
      _ => false,
    };
    if hit {
      return true;
    }
  }
  false
}
