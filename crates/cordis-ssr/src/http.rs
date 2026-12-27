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
pub(crate) fn allowlisted_preload_params(as_type: Option<&str>, crossorigin: Option<&str>) -> Option<(Option<&'static str>, Option<&'static str>)> {
  Some((
    as_type.map(|a| lookup_sorted(a.trim(), &["audio", "fetch", "font", "image", "script", "style", "track", "video"]).ok_or(())).transpose().ok()?,
    crossorigin.map(|c| lookup_sorted(c.trim(), &["", "anonymous", "use-credentials"]).ok_or(())).transpose().ok()?,
  ))
}

/// Formats an RFC 8288 HTTP `Link` preload header value for a same-origin stylesheet, modulepreload, or preload asset.
///
/// Rejects unsafe, cross-origin, protocol-relative, or header-injectable target URLs and non-allowlisted parameters.
pub fn format_link_header(href: &str, rel: &str, as_type: Option<&str>, crossorigin: Option<&str>) -> Option<String> {
  let (href, rel) = (href.trim(), rel.trim());
  if !is_same_origin_path(href) || !is_valid_http_field_value(href) || href.bytes().any(|b| matches!(b, b'<' | b'>' | b',' | b';' | b'"')) {
    return None;
  }
  let (out_rel, need_as, fixed_as) = if rel.eq_ignore_ascii_case("stylesheet") {
    ("preload", false, Some("style"))
  } else if rel.eq_ignore_ascii_case("modulepreload") {
    ("modulepreload", false, None)
  } else if rel.eq_ignore_ascii_case("preload") {
    ("preload", true, None)
  } else {
    return None;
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
/// Returns `true` if `user_agent` identifies an HTML-limited search crawler or social/link-preview bot
/// that should receive in-order SSR HTML rather than JS-driven out-of-order streaming chunks.
///
/// Performs a single-pass, zero-allocation, zero-regex ASCII case-insensitive scan.
pub fn is_html_limited_bot(user_agent: &str) -> bool {
  const BOTS: &[&[u8]] = &[
    b"applebot", b"adsbot-google", b"adidxbot", b"amazonbot", b"anthropic-ai", b"bingbot", b"bingpreview", b"baiduspider", b"bytespider", b"bitlybot", b"bitrix link preview", b"claudebot",
    b"chatgpt-user", b"chrome-lighthouse", b"discordbot", b"duckduckbot", b"embedly", b"exabot", b"facebookexternalhit", b"facebookcatalog", b"facebot", b"flipboard", b"googlebot",
    b"google-inspectiontool", b"googleother", b"googleweblight", b"gptbot", b"ia_archiver", b"linkedinbot", b"mediapartners-google", b"meta-externalagent", b"msnbot", b"nuzzel", b"oai-searchbot",
    b"outbrain", b"perplexitybot", b"petalbot", b"pinterest", b"quora link preview", b"qwantify", b"redditbot", b"rogerbot", b"slackbot", b"skypeuripreview", b"slurp", b"sogou", b"seznambot",
    b"showyoubot", b"storebot-google", b"twitterbot", b"telegrambot", b"tumblr", b"vkshare", b"whatsapp", b"w3c_validator", b"xing-contenttabreceiver", b"yandex", b"yeti",
  ];
  let b = user_agent.as_bytes();
  b.len() >= 4 && BOTS.iter().any(|&p| b.windows(p.len()).any(|w| w.eq_ignore_ascii_case(p)))
}
