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

#[inline]
pub(crate) fn lookup_sorted(s: &str, allowed: &[&'static str]) -> Option<&'static str> {
  allowed.binary_search_by(|cand| cmp_ascii_lower(cand, s)).ok().map(|i| allowed[i])
}

#[inline]
pub(crate) fn is_protocol_relative(s: &str) -> bool {
  let b = s.as_bytes();
  let Some(&first) = b.first() else { return false };
  if !matches!(first, b'/' | b'\\' | b'\t' | b'\n' | b'\r') {
    return false;
  }
  let mut it = b.iter().copied().filter(|c| !matches!(c, b'\t' | b'\n' | b'\r'));
  matches!((it.next(), it.next()), (Some(b'/' | b'\\'), Some(b'/' | b'\\')))
}

#[inline]
pub(crate) fn is_same_origin_path(s: &str) -> bool {
  s.starts_with('/') && !s.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\') && !is_protocol_relative(s)
}

#[inline]
pub(crate) fn allowlisted_preload_as(s: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &["audio", "fetch", "font", "image", "style", "track", "video"];
  lookup_sorted(s, ALLOWED)
}

#[inline]
pub(crate) fn allowlisted_crossorigin(s: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &["", "anonymous", "use-credentials"];
  lookup_sorted(s, ALLOWED)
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

/// Returns `true` if `user_agent` identifies an HTML-limited search crawler or social/link-preview bot
/// that should receive in-order SSR HTML rather than JS-driven out-of-order streaming chunks.
///
/// Performs a single-pass, zero-allocation, zero-regex ASCII case-insensitive scan.
pub fn is_html_limited_bot(user_agent: &str) -> bool {
  let b = user_agent.as_bytes();
  if b.len() < 4 {
    return false;
  }
  for i in 0..b.len() {
    let rest = &b[i..];
    let cands: &[&[u8]] = match b[i] | 0x20 {
      b'a' => &[b"applebot", b"adsbot-google", b"adidxbot", b"amazonbot", b"anthropic-ai"],
      b'b' => &[b"bingbot", b"bingpreview", b"baiduspider", b"bytespider", b"bitlybot", b"bitrix link preview"],
      b'c' => &[b"claudebot", b"chatgpt-user", b"chrome-lighthouse"],
      b'd' => &[b"discordbot", b"duckduckbot"],
      b'e' => &[b"embedly", b"exabot"],
      b'f' => &[b"facebookexternalhit", b"facebookcatalog", b"facebot", b"flipboard"],
      b'g' => &[b"googlebot", b"google-inspectiontool", b"googleother", b"googleweblight", b"gptbot"],
      b'i' => &[b"ia_archiver"],
      b'l' => &[b"linkedinbot"],
      b'm' => &[b"mediapartners-google", b"meta-externalagent", b"msnbot"],
      b'n' => &[b"nuzzel"],
      b'o' => &[b"oai-searchbot", b"outbrain"],
      b'p' => &[b"perplexitybot", b"petalbot", b"pinterest"],
      b'q' => &[b"quora link preview", b"qwantify"],
      b'r' => &[b"redditbot", b"rogerbot"],
      b's' => &[b"slackbot", b"skypeuripreview", b"slurp", b"sogou", b"seznambot", b"showyoubot", b"storebot-google"],
      b't' => &[b"twitterbot", b"telegrambot", b"tumblr"],
      b'v' => &[b"vkshare"],
      b'w' => &[b"whatsapp", b"w3c_validator"],
      b'x' => &[b"xing-contenttabreceiver"],
      b'y' => &[b"yandex", b"yeti"],
      _ => continue,
    };
    if cands.iter().any(|&p| rest.len() >= p.len() && rest[..p.len()].eq_ignore_ascii_case(p)) {
      return true;
    }
  }
  false
}
