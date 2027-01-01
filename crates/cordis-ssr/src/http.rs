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
const FETCH_PRIORITIES: &[&str] = &["auto", "high", "low"];
/// Optional RFC 8288 parameters for [`format_link_header_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkHeaderOptions<'a> {
  pub fetchpriority: Option<&'a str>,
  pub imagesrcset: Option<&'a str>,
  pub imagesizes: Option<&'a str>,
  pub media: Option<&'a str>,
}
#[inline]
fn is_valid_quoted_link_param(v: &str) -> bool {
  !v.is_empty() && v.len() <= 2048 && !v.bytes().any(|b| b < 0x20 || b == 0x7F || matches!(b, b'"' | b'\\' | b';' | b'<' | b'>')) && is_valid_http_field_value(v)
}
#[inline]
fn is_valid_link_href(href: &str) -> bool {
  is_same_origin_path(href) && is_valid_http_field_value(href) && !href.bytes().any(|b| matches!(b, b'<' | b'>' | b',' | b';' | b'"'))
}
#[inline]
fn is_valid_srcset_descriptor(desc: &str) -> bool {
  let b = desc.as_bytes();
  if b.len() < 2 {
    return false;
  }
  match b[b.len() - 1] {
    b'w' => {
      let num = &b[..b.len() - 1];
      num[0] != b'0' && num.iter().all(u8::is_ascii_digit)
    }
    b'x' => {
      let num = &b[..b.len() - 1];
      let (mut dots, mut digits, mut nonzero) = (0u8, 0usize, false);
      for &c in num {
        if c == b'.' {
          dots += 1;
          if dots > 1 {
            return false;
          }
        } else if c.is_ascii_digit() {
          digits += 1;
          nonzero |= c != b'0';
        } else {
          return false;
        }
      }
      digits > 0 && nonzero && num[0] != b'.' && num[num.len() - 1] != b'.'
    }
    _ => false,
  }
}
fn is_valid_link_imagesrcset(v: &str) -> bool {
  if !is_valid_quoted_link_param(v) {
    return false;
  }
  let (b, mut i, mut count) = (v.as_bytes(), 0usize, 0usize);
  loop {
    while i < b.len() && b[i].is_ascii_whitespace() {
      i += 1;
    }
    if i >= b.len() {
      return false;
    }
    let url_start = i;
    while i < b.len() && !b[i].is_ascii_whitespace() {
      i += 1;
    }
    let mut url_end = i;
    let mut saw_comma = false;
    if url_end > url_start && b[url_end - 1] == b',' {
      url_end -= 1;
      saw_comma = true;
    }
    let url = &v[url_start..url_end];
    if !is_valid_link_href(url) {
      return false;
    }
    count += 1;
    if !saw_comma {
      while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
      }
      if i >= b.len() {
        return count > 0;
      }
      if b[i] == b',' {
        i += 1;
        continue;
      }
      let desc_start = i;
      while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b',' {
        i += 1;
      }
      if !is_valid_srcset_descriptor(&v[desc_start..i]) {
        return false;
      }
      while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
      }
      if i >= b.len() {
        return true;
      }
      if b[i] != b',' {
        return false;
      }
      i += 1;
    }
  }
}
#[inline]
fn is_valid_origin_port(p: &str) -> bool {
  let b = p.as_bytes();
  (1..=5).contains(&b.len()) && b[0] != b'0' && b.iter().all(u8::is_ascii_digit) && p.parse::<u16>().is_ok_and(|n| n > 0)
}
#[inline]
fn is_valid_https_origin(s: &str) -> bool {
  let Some(authority) = s.strip_prefix("https://") else { return false };
  if authority.is_empty() || !is_valid_http_field_value(s) || authority.bytes().any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'<' | b'>' | b',' | b';' | b'"' | b'\\' | b'/' | b'?' | b'#' | b'@')) {
    return false;
  }
  let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
    let Some((ip, tail)) = rest.split_once(']') else { return false };
    if ip.parse::<core::net::Ipv6Addr>().is_err() {
      return false;
    }
    return tail.is_empty() || tail.strip_prefix(':').is_some_and(is_valid_origin_port);
  } else if let Some((h, p)) = authority.split_once(':') {
    (h, Some(p))
  } else {
    (authority, None)
  };
  if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
    return false;
  }
  let host_ok = host.split('.').all(|label| {
    let b = label.as_bytes();
    !b.is_empty() && b.len() <= 63 && b[0].is_ascii_alphanumeric() && b[b.len() - 1].is_ascii_alphanumeric() && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
  });
  host_ok && port.is_none_or(is_valid_origin_port)
}
pub(crate) fn allowlisted_preload_params(as_type: Option<&str>, crossorigin: Option<&str>) -> Option<(Option<&'static str>, Option<&'static str>)> {
  Some((
    as_type.map(|a| lookup_sorted(a.trim(), PRELOAD_AS_TYPES).ok_or(())).transpose().ok()?,
    crossorigin.map(|c| lookup_sorted(c.trim(), &["", "anonymous", "use-credentials"]).ok_or(())).transpose().ok()?,
  ))
}
/// Formats an RFC 8288 HTTP `Link` header value for a same-origin stylesheet/modulepreload/preload asset
/// or a canonical `https://` origin `preconnect`/`dns-prefetch` hint.
///
/// Rejects unsafe, non-canonical, protocol-relative, or header-injectable target URLs and non-allowlisted parameters.
pub fn format_link_header(href: &str, rel: &str, as_type: Option<&str>, crossorigin: Option<&str>) -> Option<String> {
  format_link_header_with_options(href, rel, as_type, crossorigin, LinkHeaderOptions::default())
}
/// Formats an RFC 8288 HTTP `Link` header value with optional `fetchpriority`, `imagesrcset`, `imagesizes`, and `media` parameters.
///
/// `imagesrcset` and `imagesizes` are only emitted on `preload` links with `as="image"`.
/// Rejects non-allowlisted `fetchpriority` values and any parameter containing control characters, newlines, semicolons, quotes, or backslashes.
pub fn format_link_header_with_options(href: &str, rel: &str, as_type: Option<&str>, crossorigin: Option<&str>, opts: LinkHeaderOptions<'_>) -> Option<String> {
  let (href, rel) = (href.trim(), rel.trim());
  let (out_rel, need_as, fixed_as, is_origin, allow_co) = match () {
    _ if rel.eq_ignore_ascii_case("stylesheet") => ("preload", false, Some("style"), false, true),
    _ if rel.eq_ignore_ascii_case("modulepreload") => ("modulepreload", false, None, false, true),
    _ if rel.eq_ignore_ascii_case("preload") => ("preload", true, None, false, true),
    _ if rel.eq_ignore_ascii_case("preconnect") => ("preconnect", false, None, true, true),
    _ if rel.eq_ignore_ascii_case("dns-prefetch") => ("dns-prefetch", false, None, true, false),
    _ => return None,
  };
  if is_origin {
    if !is_valid_https_origin(href) {
      return None;
    }
  } else if !is_valid_link_href(href) {
    return None;
  }
  let (parsed_as, out_co) = allowlisted_preload_params(if need_as { Some(as_type?) } else { None }, if allow_co { crossorigin } else { None })?;
  let eff_as = fixed_as.or(parsed_as);
  let is_image_preload = out_rel == "preload" && eff_as == Some("image");
  let out_fp = if !is_origin { opts.fetchpriority.map(|fp| lookup_sorted(fp.trim(), FETCH_PRIORITIES).ok_or(())).transpose().ok()? } else { None };
  fn parse_quoted(opt: Option<&str>, allowed: bool) -> Option<Option<&str>> {
    if !allowed {
      return Some(None);
    }
    let Some(raw) = opt else { return Some(None) };
    let v = raw.trim();
    is_valid_quoted_link_param(v).then_some(Some(v))
  }
  let out_srcset = match (is_image_preload, opts.imagesrcset) {
    (true, Some(raw)) => {
      let v = raw.trim();
      is_valid_link_imagesrcset(v).then_some(Some(v))?
    }
    _ => None,
  };
  let out_sizes = parse_quoted(opts.imagesizes, is_image_preload)?;
  let out_media = parse_quoted(opts.media, !is_origin)?;
  let extra_cap = out_fp.map_or(0, |v| v.len() + 16) + out_srcset.map_or(0, |v| v.len() + 16) + out_sizes.map_or(0, |v| v.len() + 15) + out_media.map_or(0, |v| v.len() + 10);
  let mut out = String::with_capacity(href.len() + 32 + extra_cap);
  out.extend(["<", href, ">; rel=", out_rel]);
  if let Some(a) = eff_as {
    out.extend(["; as=", a]);
  }
  if let Some(co) = out_co {
    out.extend(["; crossorigin", if co.is_empty() { "" } else { "=" }, co]);
  }
  if let Some(fp) = out_fp {
    out.extend(["; fetchpriority=", fp]);
  }
  if let Some(srcset) = out_srcset {
    out.extend(["; imagesrcset=\"", srcset, "\""]);
  }
  if let Some(sizes) = out_sizes {
    out.extend(["; imagesizes=\"", sizes, "\""]);
  }
  if let Some(media) = out_media {
    out.extend(["; media=\"", media, "\""]);
  }
  Some(out)
}
/// Validates that `hdr` is a canonical RFC 8288 `Link` header matching [`format_link_header_with_options`].
#[cfg(feature = "runtime")]
pub(crate) fn is_valid_same_origin_link_header(hdr: &str) -> bool {
  let Some(rest) = hdr.strip_prefix('<') else { return false };
  let Some(gt) = rest.find('>') else { return false };
  let href = &rest[..gt];
  if href != href.trim() {
    return false;
  }
  let Some(params) = rest[gt + 1..].strip_prefix("; rel=") else { return false };
  let (is_origin, allow_co, is_image_preload, mut tail) = if let Some(after) = params.strip_prefix("preload; as=") {
    let (as_val, tail) = after.split_once(';').map_or((after, ""), |(a, t)| (a, t));
    if PRELOAD_AS_TYPES.binary_search(&as_val).is_err() {
      return false;
    }
    let next = if tail.is_empty() { "" } else { tail.strip_prefix(' ').unwrap_or("\0") };
    (false, true, as_val == "image", next)
  } else if let Some(after) = params.strip_prefix("modulepreload") {
    (false, true, false, if after.is_empty() { "" } else { after.strip_prefix("; ").unwrap_or("\0") })
  } else if let Some(after) = params.strip_prefix("preconnect") {
    (true, true, false, if after.is_empty() { "" } else { after.strip_prefix("; ").unwrap_or("\0") })
  } else if let Some(after) = params.strip_prefix("dns-prefetch") {
    (true, false, false, after)
  } else {
    return false;
  };
  let href_ok = if is_origin { is_valid_https_origin(href) } else { is_valid_link_href(href) };
  if !href_ok {
    return false;
  }
  if !allow_co {
    return tail.is_empty();
  }
  let mut stage = 0u8;
  while !tail.is_empty() {
    let (part, rest) = match tail.split_once("; ") {
      Some((p, r)) => (p, r),
      None => (tail, ""),
    };
    if stage < 1 && matches!(part, "crossorigin" | "crossorigin=anonymous" | "crossorigin=use-credentials") {
      stage = 1;
    } else if !is_origin
      && stage < 2
      && let Some(fp) = part.strip_prefix("fetchpriority=")
      && FETCH_PRIORITIES.binary_search(&fp).is_ok()
    {
      stage = 2;
    } else if is_image_preload
      && stage < 3
      && let Some(v) = part.strip_prefix("imagesrcset=\"").and_then(|s| s.strip_suffix('"'))
      && v == v.trim()
      && is_valid_link_imagesrcset(v)
    {
      stage = 3;
    } else if is_image_preload
      && stage < 4
      && let Some(v) = part.strip_prefix("imagesizes=\"").and_then(|s| s.strip_suffix('"'))
      && v == v.trim()
      && is_valid_quoted_link_param(v)
    {
      stage = 4;
    } else if !is_origin
      && stage < 5
      && let Some(v) = part.strip_prefix("media=\"").and_then(|s| s.strip_suffix('"'))
      && v == v.trim()
      && is_valid_quoted_link_param(v)
    {
      stage = 5;
    } else {
      return false;
    }
    tail = rest;
  }
  true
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
