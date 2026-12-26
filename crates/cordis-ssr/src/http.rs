use alloc::string::String;
pub use cordis_integrity::{is_valid_http_field_value, is_valid_http_token};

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

#[inline]
pub(crate) fn allowlisted_preload_as(s: &str) -> Option<&'static str> {
  lookup_sorted(s, &["audio", "fetch", "font", "image", "script", "style", "track", "video"])
}

#[inline]
pub(crate) fn allowlisted_crossorigin(s: &str) -> Option<&'static str> {
  lookup_sorted(s, &["", "anonymous", "use-credentials"])
}

/// Formats an RFC 8288 HTTP `Link` preload header value for a same-origin stylesheet, modulepreload, or preload asset.
///
/// Rejects unsafe, cross-origin, protocol-relative, or header-injectable target URLs and non-allowlisted parameters.
pub fn format_link_header(href: &str, rel: &str, as_type: Option<&str>, crossorigin: Option<&str>) -> Option<String> {
  let href = href.trim();
  if !is_same_origin_path(href) || !is_valid_http_field_value(href) || href.bytes().any(|b| matches!(b, b'<' | b'>' | b',' | b';' | b'"')) {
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
  out.extend(["<", href, ">; rel=", out_rel]);
  if let Some(a) = out_as {
    out.extend(["; as=", a]);
  }
  if let Some(co) = out_co {
    out.push_str("; crossorigin");
    if !co.is_empty() {
      out.extend(["=", co]);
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
