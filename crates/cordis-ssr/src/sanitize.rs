use crate::{
  escape::{first_mask_offset, has_zero_byte},
  fragment::HeadElement,
  html::Attrs,
  http::{allowlisted_preload_params, is_protocol_relative, is_same_origin_path, lookup_sorted},
};
use memchr::memchr;
use std::{borrow::Cow, prelude::v1::*};
#[inline(always)]
pub(crate) fn has_ascii_prefix(s: &str, prefix: &[u8]) -> bool {
  s.as_bytes().get(..prefix.len()).is_some_and(|h| h.eq_ignore_ascii_case(prefix))
}
fn allowlisted_meta<'a>(s: &'a str, exact: &[&'static str], prefixes: &[&[u8]]) -> Option<&'a str> {
  (!s.bytes().any(|b| b < 0x20 || b == 0x7F)).then(|| s.trim_matches(' ')).filter(|t| {
    !t.is_empty()
      && t.len() <= 64
      && !t.as_bytes().contains(&b' ')
      && ((!exact.is_empty() && lookup_sorted(t, exact).is_some())
        || prefixes.iter().any(|&p| has_ascii_prefix(t, p) && !t[p.len()..].is_empty() && t.as_bytes()[p.len()..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))))
  })
}
fn url_scheme(s: &str) -> Option<&str> {
  let i = s.as_bytes().iter().position(|&c| matches!(c, b':' | b'/' | b'?' | b'#'))?;
  (s.as_bytes()[i] == b':').then_some(&s[..i])
}
#[inline(always)]
pub fn is_reserved_cordis_attr(n: &str) -> bool {
  has_ascii_prefix(n, b"data-cordis")
}
#[inline]
fn is_name_char(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')
}
#[inline]
fn valid_name(n: &str) -> bool {
  !n.is_empty() && n.bytes().all(is_name_char)
}
#[inline]
pub fn sanitize_precedence(raw: &str) -> Option<&str> {
  let t = raw.trim();
  (!t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))).then_some(t)
}
#[inline]
pub fn sanitize_style_attr(css: &str) -> Option<&str> {
  (memchr(b'<', css.as_bytes()).is_none() && is_safe_css(css)).then_some(css)
}
#[inline]
pub fn visit_sanitized_style_attr<E>(css: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  sanitize_style_attr(css).filter(|s| !s.is_empty()).map_or(Ok(()), &mut emit)
}
#[inline(always)]
fn sanitize_trimmed_url(t: &str) -> &str {
  if !t.starts_with("https://") && !t.starts_with("http://") && (is_protocol_relative(t) || url_scheme(t).is_some_and(|s| !is_safe_url_scheme(s))) { "about:blank" } else { t }
}
#[inline]
pub fn sanitize_url_slice(url: &str) -> &str {
  sanitize_trimmed_url(&url[url.bytes().take_while(|&b| b <= 0x20).count()..])
}
#[inline]
pub fn visit_sanitized_url_attr<E>(url: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  let s = sanitize_url_slice(url);
  if s.is_empty() { Ok(()) } else { emit(s) }
}
fn allowlisted_fragment_tag(tag: &str) -> Option<&'static str> {
  const TAGS: &[&str] = &[
    "a", "abbr", "address", "article", "aside", "b", "bdi", "bdo", "blockquote", "br", "caption", "cite", "code", "col", "colgroup", "data", "dd", "del", "details", "dfn", "div", "dl", "dt", "em",
    "figcaption", "figure", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "i", "img", "ins", "kbd", "li", "main", "mark", "nav", "ol", "p", "picture", "pre", "q", "rp",
    "rt", "ruby", "s", "samp", "search", "section", "small", "span", "strong", "sub", "summary", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "time", "tr", "u", "ul", "var", "wbr",
  ];
  match tag {
    "div" => Some("div"),
    "span" => Some("span"),
    "a" => Some("a"),
    "p" => Some("p"),
    _ => lookup_sorted(tag, TAGS),
  }
}
fn sanitize_head_link_url<'a>(canonical_rel: &str, url: &'a str) -> Option<&'a str> {
  let t = url.trim_matches(|c: char| (c as u32) <= 0x20);
  if t.is_empty() {
    None
  } else if matches!(canonical_rel, "dns-prefetch" | "preconnect") {
    is_same_origin_path(t).then_some(t)
  } else if is_same_origin_path(t) || ((has_ascii_prefix(t, b"https://") || has_ascii_prefix(t, b"http://")) && !t.bytes().any(|b| b <= 0x20 || b == 0x7F)) {
    Some(t)
  } else if is_protocol_relative(t) {
    Some("about:blank")
  } else {
    url_scheme(t).and_then(|s| (!is_safe_url_scheme(s)).then_some("about:blank"))
  }
}
#[derive(Clone, Copy, Default, Eq)]
struct CssTokenMatcher {
  at: bool,
  buf: [u8; 18],
  len: u8,
  wait: u8,
}
impl PartialEq for CssTokenMatcher {
  fn eq(&self, o: &Self) -> bool {
    (self.at, self.wait, self.len) == (o.at, o.wait, o.len) && (self.len == u8::MAX || self.buf[..self.len as usize] == o.buf[..o.len as usize])
  }
}
impl CssTokenMatcher {
  fn feed(&mut self, c: u8) -> bool {
    if c == b'@' {
      (self.at, self.len, self.wait) = (true, 0, 0);
      return false;
    }
    if c.is_ascii_alphanumeric() || c == b'-' {
      self.wait = 0;
      if (self.len as usize) < self.buf.len() {
        self.buf[self.len as usize] = c;
        self.len += 1;
        let tok = &self.buf[..self.len as usize];
        return tok == CSS_MOZ_BINDING || (self.at && is_blocked_css_at_tok(tok));
      }
      self.len = u8::MAX;
      return false;
    }
    let len = std::mem::take(&mut self.len);
    self.at = false;
    if self.wait != 0 {
      let hit = c == self.wait;
      if !hit && !c.is_ascii_whitespace() {
        self.wait = 0;
      }
      return hit;
    }
    let exp = if (len as usize) <= self.buf.len() { blocked_css_trigger(&self.buf[..len as usize]) } else { 0 };
    if exp != 0 && c.is_ascii_whitespace() {
      self.wait = exp;
    }
    exp != 0 && c == exp
  }
}
const CSS_MOZ_BINDING: &[u8] = b"-moz-binding";
const CSS_AT_BLOCKED: &[&[u8]] = &[b"import", b"charset"];
#[inline(always)]
fn is_blocked_css_at_tok(tok: &[u8]) -> bool {
  CSS_AT_BLOCKED.contains(&tok)
}
#[inline(always)]
fn starts_with_blocked_css_at(rest: &[u8]) -> bool {
  CSS_AT_BLOCKED.iter().any(|&kw| rest.get(..kw.len()).is_some_and(|h| h.eq_ignore_ascii_case(kw)))
}
#[inline(always)]
const fn is_css_ident(c: u8) -> bool {
  c.is_ascii_alphanumeric() || c == b'-'
}
#[inline(always)]
fn find_css_comment_end(rest: &[u8]) -> Option<usize> {
  let mut p = 0usize;
  while let Some(rel) = memchr(b'*', &rest[p..]) {
    let idx = p + rel;
    if rest.get(idx + 1) == Some(&b'/') {
      return memchr(0, &rest[..idx]).is_none().then_some(idx);
    }
    p = idx + 1;
  }
  None
}
#[inline(always)]
fn prev_css_ident(b: &[u8], mut end: usize) -> &[u8] {
  while end > 0 && b[end - 1].is_ascii_whitespace() {
    end -= 1;
  }
  let mut start = end;
  while start > 0 && is_css_ident(b[start - 1]) {
    start -= 1;
  }
  &b[start..end]
}
#[inline(always)]
fn blocked_css_trigger(tok: &[u8]) -> u8 {
  match tok.len() {
    3 if tok.eq_ignore_ascii_case(b"url") || tok.eq_ignore_ascii_case(b"src") => b'(',
    4 if tok.eq_ignore_ascii_case(b"data") => b':',
    5 if tok.eq_ignore_ascii_case(b"image") => b'(',
    8 if tok.eq_ignore_ascii_case(b"vbscript") || tok.eq_ignore_ascii_case(b"behavior") => b':',
    9 if tok.eq_ignore_ascii_case(b"image-set") => b'(',
    10 if tok.eq_ignore_ascii_case(b"javascript") => b':',
    10 if tok.eq_ignore_ascii_case(b"expression") || tok.eq_ignore_ascii_case(b"cross-fade") => b'(',
    17 if tok.eq_ignore_ascii_case(b"-webkit-image-set") => b'(',
    18 if tok.eq_ignore_ascii_case(b"-webkit-cross-fade") => b'(',
    _ => 0,
  }
}
#[inline(always)]
fn is_blocked_css_func(tok: &[u8]) -> bool {
  blocked_css_trigger(tok) == b'('
}
#[inline(always)]
fn is_blocked_css_colon(tok: &[u8]) -> bool {
  blocked_css_trigger(tok) == b':'
}
#[inline(always)]
const fn swar_css_mask(w: u64) -> u64 {
  has_zero_byte(w)
    | has_zero_byte(w ^ 0x2222_2222_2222_2222)
    | has_zero_byte(w ^ 0x2727_2727_2727_2727)
    | has_zero_byte(w ^ 0x5C5C_5C5C_5C5C_5C5C)
    | has_zero_byte(w ^ 0x2F2F_2F2F_2F2F_2F2F)
    | has_zero_byte(w ^ 0x2828_2828_2828_2828)
    | has_zero_byte(w ^ 0x3A3A_3A3A_3A3A_3A3A)
    | has_zero_byte(w ^ 0x4040_4040_4040_4040)
    | has_zero_byte(w ^ 0x2D2D_2D2D_2D2D_2D2D)
}
#[inline(always)]
fn can_skip_comment_fast(b: &[u8], mut pos: usize) -> bool {
  while pos > 0 && b[pos - 1].is_ascii_whitespace() {
    pos -= 1;
  }
  pos == 0 || matches!(b[pos - 1], b';' | b'{' | b'}')
}
enum CssFastStep {
  Continue,
  Jump(usize),
  Reject,
  Fallback,
}
#[inline(always)]
fn check_css_special(b: &[u8], pos: usize) -> CssFastStep {
  match b[pos] {
    0 => CssFastStep::Reject,
    b'"' | b'\'' | b'\\' => CssFastStep::Fallback,
    b'/' if b.get(pos + 1) == Some(&b'*') => {
      if !can_skip_comment_fast(b, pos) {
        return CssFastStep::Fallback;
      }
      match find_css_comment_end(&b[pos + 2..]) {
        Some(end) => CssFastStep::Jump(pos + end + 4),
        None => CssFastStep::Reject,
      }
    }
    b'(' if is_blocked_css_func(prev_css_ident(b, pos)) => CssFastStep::Reject,
    b':' if is_blocked_css_colon(prev_css_ident(b, pos)) => CssFastStep::Reject,
    b'@' if starts_with_blocked_css_at(&b[pos + 1..]) => CssFastStep::Reject,
    b'-' if (pos == 0 || !is_css_ident(b[pos - 1])) && b[pos..].get(..CSS_MOZ_BINDING.len()).is_some_and(|h| h.eq_ignore_ascii_case(CSS_MOZ_BINDING)) => CssFastStep::Reject,
    _ => CssFastStep::Continue,
  }
}
/// Returns `true` if `css` passes strict CSS validation, rejecting exfiltration/script-execution
/// primitives (`url(`, `src(`, `image(`, `image-set(`, `-webkit-image-set(`, `cross-fade(`,
/// `expression(`, `@import`, `@charset`, `-moz-binding`, `behavior:`, `javascript:`, `vbscript:`,
/// `data:`), NUL bytes, unclosed comments, and unclosed or multiline strings (including via CSS
/// backslash escapes or comment splitting).
pub fn is_safe_css(css: &str) -> bool {
  let b = css.as_bytes();
  let mut i = 0usize;
  'fast: while i < b.len() {
    let (chunks, rem) = b[i..].as_chunks::<8>();
    for chunk in chunks {
      let mut m = swar_css_mask(u64::from_le_bytes(*chunk));
      while m != 0 {
        let pos = i + first_mask_offset(m);
        m &= m - 1;
        match check_css_special(b, pos) {
          CssFastStep::Continue => {}
          CssFastStep::Jump(next) => {
            i = next;
            continue 'fast;
          }
          CssFastStep::Reject => return false,
          CssFastStep::Fallback => return is_safe_css_slow(b),
        }
      }
      i += 8;
    }
    for j in 0..rem.len() {
      match check_css_special(b, i + j) {
        CssFastStep::Continue => {}
        CssFastStep::Jump(next) => {
          i = next;
          continue 'fast;
        }
        CssFastStep::Reject => return false,
        CssFastStep::Fallback => return is_safe_css_slow(b),
      }
    }
    return true;
  }
  true
}
#[cold]
#[inline(never)]
fn is_safe_css_slow(b: &[u8]) -> bool {
  let (mut spaced, mut stripped, mut stripped_len, mut quote, mut i) = (CssTokenMatcher::default(), [CssTokenMatcher::default(); 8], 0usize, 0u8, 0usize);
  while i < b.len() {
    let c = b[i];
    if c == 0 || (quote != 0 && matches!(c, b'\n' | b'\r' | b'\x0C')) {
      return false;
    }
    if quote == 0 && c == b'/' && b.get(i + 1) == Some(&b'*') {
      let prev = spaced;
      if spaced.feed(b' ') {
        return false;
      }
      if prev != spaced && prev.len != u8::MAX && !stripped[..stripped_len].contains(&prev) {
        if stripped_len == stripped.len() {
          return false;
        }
        (stripped[stripped_len], stripped_len) = (prev, stripped_len + 1);
      }
      let Some(end) = find_css_comment_end(&b[i + 2..]) else { return false };
      i += end + 4;
      continue;
    }
    let ch = if c == b'\\' {
      i += 1;
      if i >= b.len() {
        return quote == 0;
      }
      match decode_css_escape(b, &mut i) {
        Ok(Some(d)) => d,
        Ok(None) => continue,
        Err(()) => return false,
      }
    } else {
      quote = if quote == c {
        0
      } else if quote == 0 && matches!(c, b'"' | b'\'') {
        c
      } else {
        quote
      };
      i += 1;
      c.to_ascii_lowercase()
    };
    if spaced.feed(ch) {
      return false;
    }
    let mut w = 0;
    for k in 0..stripped_len {
      let mut m = stripped[k];
      if m.feed(ch) {
        return false;
      }
      if (m.at || m.len != 0 || m.wait != 0) && m.len != u8::MAX && m != spaced && !stripped[..w].contains(&m) {
        (stripped[w], w) = (m, w + 1);
      }
    }
    stripped_len = w;
  }
  quote == 0
}
fn decode_css_escape(b: &[u8], i: &mut usize) -> Result<Option<u8>, ()> {
  let c0 = b[*i];
  if matches!(c0, b'\n' | b'\r' | b'\x0C') {
    *i += 1 + usize::from(c0 == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    return Ok(None);
  }
  if c0 == 0 {
    return Err(());
  }
  if !c0.is_ascii_hexdigit() {
    *i += 1;
    return Ok(Some(c0.to_ascii_lowercase()));
  }
  let (end, mut val) = ((*i + 6).min(b.len()), 0u32);
  while *i < end {
    let Some(d) = (b[*i] as char).to_digit(16) else { break };
    val = (val << 4) | d;
    *i += 1;
  }
  if b.get(*i).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
    *i += 1 + usize::from(b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n'));
  }
  let ok = val != 0 && (val >= 0x20 || matches!(val, 0x09 | 0x0A | 0x0C | 0x0D)) && val != 0x7F;
  ok.then(|| Some(if val < 0x80 { (val as u8).to_ascii_lowercase() } else { 0xFF })).ok_or(())
}
#[inline]
fn opt_sanitized_precedence(val: Option<&str>) -> Option<Option<&str>> {
  match val {
    Some(p) => sanitize_precedence(p).map(Some),
    None => Some(None),
  }
}
pub(crate) fn visit_safe_head_element<T>(
  el: &HeadElement, out: &mut T, on_void: impl FnOnce(&mut T, &'static str, &[(&'static str, &str)]), on_style: impl FnOnce(&mut T, &str, Option<&str>, Option<&str>),
) {
  const LINK_RELS: &[&str] = &["alternate", "author", "canonical", "dns-prefetch", "help", "icon", "license", "next", "nofollow", "noopener", "noreferrer", "preconnect", "prev"];
  const CHARSETS: &[&str] = &["iso-8859-1", "us-ascii", "utf-8", "windows-1252"];
  const HTTP_EQUIVS: &[&str] = &["content-language", "x-dns-prefetch-control", "x-ua-compatible"];
  const META_NAMES: &[&str] =
    &["application-name", "author", "color-scheme", "creator", "description", "format-detection", "generator", "googlebot", "keywords", "publisher", "rating", "robots", "theme-color", "viewport"];
  const META_NAME_PFX: &[&[u8]] = &[b"twitter:", b"og:", b"article:", b"book:", b"profile:", b"music:", b"video:", b"dc.", b"apple-mobile-web-app-"];
  const META_PROP_PFX: &[&[u8]] = &[b"og:", b"article:", b"book:", b"profile:", b"music:", b"video:", b"product:", b"twitter:", b"fb:"];
  match el {
    HeadElement::Meta { name, content } => allowlisted_meta(name, META_NAMES, META_NAME_PFX).map_or((), |n| on_void(out, "meta", &[("name", n), ("content", content)])),
    HeadElement::PropertyMeta { property, content } => allowlisted_meta(property, &[], META_PROP_PFX).map_or((), |p| on_void(out, "meta", &[("property", p), ("content", content)])),
    HeadElement::Charset(cs) => lookup_sorted(cs.trim(), CHARSETS).map_or((), |c| on_void(out, "meta", &[("charset", c)])),
    HeadElement::HttpEquiv { http_equiv, content } => lookup_sorted(http_equiv.trim(), HTTP_EQUIVS).map_or((), |c| on_void(out, "meta", &[("http-equiv", c), ("content", content)])),
    HeadElement::Link { rel, href } => {
      if let Some((r, h)) = lookup_sorted(rel.trim(), LINK_RELS).and_then(|r| sanitize_head_link_url(r, href).map(|h| (r, h))) {
        on_void(out, "link", &[("rel", r), ("href", h)]);
      }
    }
    HeadElement::Style(css) if is_safe_css(css) => on_style(out, css, None, None),
    HeadElement::StyleBlock { css, precedence, key } if is_safe_css(css) => {
      let Some(prec) = opt_sanitized_precedence(precedence.as_deref()) else { return };
      let Some(sk) = opt_sanitized_precedence(key.as_deref()) else { return };
      on_style(out, css, prec, sk);
    }
    HeadElement::Stylesheet { href, precedence } => {
      let trimmed = href.trim();
      let Some(prec) = is_same_origin_path(trimmed).then(|| opt_sanitized_precedence(precedence.as_deref())).flatten() else { return };
      let attrs = [("rel", "stylesheet"), ("href", trimmed), ("data-cordis-p", prec.unwrap_or(""))];
      on_void(out, "link", &attrs[..2 + usize::from(prec.is_some())]);
    }
    HeadElement::Preload { href, as_type, crossorigin } => {
      let trimmed = href.trim();
      let Some((Some(as_val), co)) = allowlisted_preload_params(Some(as_type), crossorigin.as_deref()).filter(|&(a, _)| a != Some("script") && is_same_origin_path(trimmed)) else { return };
      let attrs = [("rel", "preload"), ("href", trimmed), ("as", as_val), ("crossorigin", co.unwrap_or(""))];
      on_void(out, "link", &attrs[..3 + usize::from(co.is_some())]);
    }
    HeadElement::Style(_) | HeadElement::StyleBlock { .. } => {}
  }
}
#[inline]
pub fn is_blocked_fragment_id(val: &str) -> bool {
  const BLOCKED_DOM_GLOBALS: &[&str] = &[
    "__proto__", "activeelement", "addeventlistener", "array", "atob", "body", "boolean", "caches", "cancelidlecallback", "cleartimeout", "constructor", "cookie", "createelement", "crypto",
    "currentscript", "customelements", "defaultview", "document", "documentelement", "domain", "eval", "fetch", "forms", "frames", "function", "getelementbyid", "hasownproperty", "head", "history",
    "images", "implementation", "indexeddb", "intersectionobserver", "links", "localstorage", "location", "map", "matchmedia", "navigator", "number", "object", "opener", "parent", "promise",
    "prototype", "proxy", "queryselector", "queryselectorall", "readystate", "referrer", "reflect", "requestidlecallback", "screen", "scripts", "self", "sessionstorage", "set", "settimeout",
    "string", "stylesheets", "symbol", "title", "top", "tostring", "url", "valueof", "window",
  ];
  let raw = val.as_bytes();
  let t = if raw.first().is_some_and(|b| (0x21..=0x7E).contains(b)) && raw.last().is_some_and(|b| (0x21..=0x7E).contains(b)) { val } else { val.trim() };
  let b = t.as_bytes();
  b.is_empty()
    || matches!(b[0], b'c' | b'C' if has_ascii_prefix(t, b"cordis-") || t.eq_ignore_ascii_case("cordis"))
    || (b[0] == b'$' && has_ascii_prefix(t, b"$cordis"))
    || ((3..=20).contains(&b.len()) && b.iter().all(|&c| c.is_ascii_alphabetic() || c == b'_') && lookup_sorted(t, BLOCKED_DOM_GLOBALS).is_some())
}
fn allowlisted_fragment_attr_key(k: &str, v: &str) -> Option<Option<&'static str>> {
  const ATTRS: &[&str] = &["alt", "class", "href", "rel", "role", "src", "srcset", "target", "title"];
  match k {
    "class" => Some(Some("class")),
    "href" => Some(Some("href")),
    "src" => Some(Some("src")),
    _ if k.eq_ignore_ascii_case("id") => (!is_blocked_fragment_id(v)).then_some(Some("id")),
    _ => lookup_sorted(k, ATTRS).map(Some).or_else(|| ((has_ascii_prefix(k, b"data-") || has_ascii_prefix(k, b"aria-")) && !is_reserved_cordis_attr(k) && valid_name(k)).then_some(None)),
  }
}
pub(crate) fn sanitize_fragment_element(tag: &str, attrs: Vec<(String, String)>) -> Option<(&'static str, Attrs)> {
  let canonical = allowlisted_fragment_tag(tag)?;
  let clean = attrs
    .into_iter()
    .filter_map(|(k, v)| {
      allowlisted_fragment_attr_key(&k, &v).map(|c| (c.map_or_else(|| Cow::Owned(if k.bytes().any(|b| b.is_ascii_uppercase()) { k.to_ascii_lowercase() } else { k }), Cow::Borrowed), Cow::Owned(v)))
    })
    .collect();
  Some((canonical, clean))
}
#[cold]
#[inline(never)]
fn valid_attr_name_non_ascii(n: &str) -> bool {
  n.chars().all(|c| if c.is_ascii() { is_name_char(c as u8) } else { !c.is_control() && !c.is_whitespace() && !(0xFDD0..=0xFDEF).contains(&(c as u32)) && ((c as u32) & 0xFFFE) != 0xFFFE })
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrKind {
  Blocked,
  DomId,
  Url,
  Srcset,
  Style,
  Normal,
}
#[inline]
pub fn classify_attr(n: &str) -> AttrKind {
  let b = n.as_bytes();
  let Some(&first) = b.first() else { return AttrKind::Blocked };
  let b0 = first | 0x20;
  match (b.len(), b0) {
    (2, b'i') if (b[1] | 0x20) == b'd' => return AttrKind::DomId,
    (3, b's') if b.eq_ignore_ascii_case(b"src") => return AttrKind::Url,
    (4, b'n') if b.eq_ignore_ascii_case(b"name") => return AttrKind::DomId,
    (4, b'h' | b'c' | b'd') if b.eq_ignore_ascii_case(b"href") || b.eq_ignore_ascii_case(b"cite") || b.eq_ignore_ascii_case(b"data") => return AttrKind::Url,
    (5, b'c') if b == b"class" => return AttrKind::Normal,
    (5, b's') if b.eq_ignore_ascii_case(b"style") => return AttrKind::Style,
    (5, b't') if b == b"title" => return AttrKind::Normal,
    (6, b's') if b.eq_ignore_ascii_case(b"srcdoc") => return AttrKind::Blocked,
    (6, b's') if b.eq_ignore_ascii_case(b"srcset") => return AttrKind::Srcset,
    (6, b'a' | b'p') if b.eq_ignore_ascii_case(b"action") || b.eq_ignore_ascii_case(b"poster") => return AttrKind::Url,
    (10, b'f' | b'x' | b'b') if b.eq_ignore_ascii_case(b"formaction") || b.eq_ignore_ascii_case(b"xlink:href") || b.eq_ignore_ascii_case(b"background") => return AttrKind::Url,
    (11, b'i') if b.eq_ignore_ascii_case(b"imagesrcset") => return AttrKind::Srcset,
    _ => {}
  }
  if (!valid_name(n) && !valid_attr_name_non_ascii(n)) || is_event_handler_attr(n) || is_reserved_cordis_attr(n) {
    return AttrKind::Blocked;
  }
  AttrKind::Normal
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum TagFlag {
  Valid = 1 << 0,
  Void = 1 << 1,
  RawtextOrRcdata = 1 << 2,
  SpecialTmpl = 1 << 3,
  Head = 1 << 4,
  Plaintext = 1 << 5,
  Html = 1 << 6,
  Body = 1 << 7,
  ScriptOrStyle = 1 << 8,
  Template = 1 << 9,
  Noscript = 1 << 10,
}
#[derive(Clone, Copy, Default)]
pub(crate) struct TagFlags(u16);
impl From<&str> for TagFlags {
  #[inline]
  fn from(tag: &str) -> Self {
    classify_tag(tag)
  }
}
impl TagFlags {
  const VALID: u16 = TagFlag::Valid as u16;
  const VOID: u16 = TagFlag::Void as u16;
  const RAWTEXT_OR_RCDATA: u16 = TagFlag::RawtextOrRcdata as u16;
  const SPECIAL_TMPL: u16 = TagFlag::SpecialTmpl as u16;
  const HEAD: u16 = TagFlag::Head as u16;
  const PLAINTEXT: u16 = TagFlag::Plaintext as u16;
  const HTML: u16 = TagFlag::Html as u16;
  const BODY: u16 = TagFlag::Body as u16;
  const SCRIPT_OR_STYLE: u16 = TagFlag::ScriptOrStyle as u16;
  const TEMPLATE: u16 = TagFlag::Template as u16;
  const NOSCRIPT: u16 = TagFlag::Noscript as u16;
  const VALID_ONLY: Self = Self(Self::VALID);
  #[inline(always)]
  pub(crate) const fn has(self, flag: TagFlag) -> bool {
    (self.0 & (flag as u16)) != 0
  }
}
#[inline]
fn classify_tag(tag: &str) -> TagFlags {
  let b = tag.as_bytes();
  let Some(&first) = b.first() else { return TagFlags(0) };
  const RAW_TMPL: u16 = TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL;
  match (b.len(), first | 0x20) {
    (1, b'p' | b'a') => return TagFlags::VALID_ONLY,
    (2, b't') if b == b"td" || b == b"tr" => return TagFlags::VALID_ONLY,
    (2, b'b' | b'h') if (b[1] | 0x20) == b'r' => return TagFlags(TagFlags::VALID | TagFlags::VOID),
    (3, b'd') if b == b"div" => return TagFlags::VALID_ONLY,
    (3, b'i' | b'c' | b'w') if b.eq_ignore_ascii_case(b"img") || b.eq_ignore_ascii_case(b"col") || b.eq_ignore_ascii_case(b"wbr") => return TagFlags(TagFlags::VALID | TagFlags::VOID),
    (3, b's') if b.eq_ignore_ascii_case(b"svg") => return TagFlags(TagFlags::VALID | TagFlags::SPECIAL_TMPL),
    (3, b'x') if b.eq_ignore_ascii_case(b"xmp") => return TagFlags(TagFlags::VALID | RAW_TMPL),
    (4, b's') if b == b"span" => return TagFlags::VALID_ONLY,
    (4, b'h') if b.eq_ignore_ascii_case(b"head") => return TagFlags(TagFlags::VALID | TagFlags::HEAD),
    (4, b'h') if b.eq_ignore_ascii_case(b"html") => return TagFlags(TagFlags::VALID | TagFlags::HTML),
    (4, b'b') if b.eq_ignore_ascii_case(b"body") => return TagFlags(TagFlags::VALID | TagFlags::BODY),
    (4, b'm') if b.eq_ignore_ascii_case(b"math") => return TagFlags(TagFlags::VALID | TagFlags::SPECIAL_TMPL),
    (4, b'm' | b'l' | b'a' | b'b') if b.eq_ignore_ascii_case(b"meta") || b.eq_ignore_ascii_case(b"link") || b.eq_ignore_ascii_case(b"area") || b.eq_ignore_ascii_case(b"base") => {
      return TagFlags(TagFlags::VALID | TagFlags::VOID);
    }
    (5, b'i' | b'e' | b't') if b.eq_ignore_ascii_case(b"input") || b.eq_ignore_ascii_case(b"embed") || b.eq_ignore_ascii_case(b"track") => return TagFlags(TagFlags::VALID | TagFlags::VOID),
    (5, b's') if b.eq_ignore_ascii_case(b"style") => return TagFlags(TagFlags::VALID | RAW_TMPL | TagFlags::SCRIPT_OR_STYLE),
    (5, b't') if b.eq_ignore_ascii_case(b"title") => return TagFlags(TagFlags::VALID | RAW_TMPL),
    (6, b's') if b.eq_ignore_ascii_case(b"source") => return TagFlags(TagFlags::VALID | TagFlags::VOID),
    (6, b's') if b.eq_ignore_ascii_case(b"script") => return TagFlags(TagFlags::VALID | RAW_TMPL | TagFlags::SCRIPT_OR_STYLE),
    (6, b'i') if b.eq_ignore_ascii_case(b"iframe") => return TagFlags(TagFlags::VALID | RAW_TMPL),
    (7, b'n') if b.eq_ignore_ascii_case(b"noembed") => return TagFlags(TagFlags::VALID | RAW_TMPL),
    (7, b'a') if b == b"article" => return TagFlags::VALID_ONLY,
    (8, b't') if b.eq_ignore_ascii_case(b"template") => return TagFlags(TagFlags::VALID | TagFlags::SPECIAL_TMPL | TagFlags::TEMPLATE),
    (8, b't' | b'n') if b.eq_ignore_ascii_case(b"textarea") || b.eq_ignore_ascii_case(b"noframes") => return TagFlags(TagFlags::VALID | RAW_TMPL),
    (8, b'n') if b.eq_ignore_ascii_case(b"noscript") => return TagFlags(TagFlags::VALID | TagFlags::SPECIAL_TMPL | TagFlags::NOSCRIPT),
    (9, b'p') if b.eq_ignore_ascii_case(b"plaintext") => return TagFlags(TagFlags::VALID | RAW_TMPL | TagFlags::PLAINTEXT),
    _ => {}
  }
  if valid_name(tag) { TagFlags::VALID_ONLY } else { TagFlags(0) }
}
#[inline]
fn is_safe_url_scheme(s: &str) -> bool {
  matches!(s.len(), 3..=6) && (s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("mailto") || s.eq_ignore_ascii_case("tel"))
}
#[inline]
pub fn is_void_tag(t: &str) -> bool {
  classify_tag(t).has(TagFlag::Void)
}
#[inline]
pub fn is_raw_text_tag(t: &str) -> bool {
  classify_tag(t).has(TagFlag::RawtextOrRcdata) && !t.eq_ignore_ascii_case("iframe")
}
#[inline]
pub fn is_url_attr(n: &str) -> bool {
  classify_attr(n) == AttrKind::Url
}
#[inline(always)]
pub fn is_event_handler_attr(n: &str) -> bool {
  n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on")
}
#[inline]
pub fn is_dom_id_attr(n: &str) -> bool {
  classify_attr(n) == AttrKind::DomId
}
#[inline]
pub fn is_srcdoc_attr(n: &str) -> bool {
  n.eq_ignore_ascii_case("srcdoc")
}
#[inline]
pub fn is_srcset_attr(n: &str) -> bool {
  classify_attr(n) == AttrKind::Srcset
}
#[inline]
pub fn is_style_attr(n: &str) -> bool {
  classify_attr(n) == AttrKind::Style
}
#[inline(always)]
fn scan_srcset_url_end(b: &[u8], mut i: usize) -> usize {
  let (chunks, rem) = b[i..].as_chunks::<8>();
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let mut m = w.wrapping_sub(0x2121_2121_2121_2121) & !w & 0x8080_8080_8080_8080;
    while m != 0 {
      let pos = i + ((m.trailing_zeros() >> 3) as usize);
      if b[pos].is_ascii_whitespace() {
        return pos;
      }
      m &= m - 1;
    }
    i += 8;
  }
  for &c in rem {
    if c.is_ascii_whitespace() {
      return i;
    }
    i += 1;
  }
  b.len()
}
#[inline]
pub fn visit_sanitized_srcset_attr<E>(src: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  let (b, mut i, mut clean_start) = (src.as_bytes(), 0usize, 0usize);
  while i < b.len() {
    while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b',') {
      i += 1;
    }
    if i >= b.len() {
      break;
    }
    let url_start = i;
    i = scan_srcset_url_end(b, i);
    let mut trimmed_end = i;
    while trimmed_end > url_start && b[trimmed_end - 1] == b',' {
      trimmed_end -= 1;
    }
    let trimmed = &src[url_start..trimmed_end];
    let sanitized = if b[url_start] <= 0x20 { sanitize_url_slice(trimmed) } else { sanitize_trimmed_url(trimmed) };
    if sanitized.as_ptr() != trimmed.as_ptr() || sanitized.len() != trimmed.len() {
      if clean_start < url_start {
        emit(&src[clean_start..url_start])?;
      }
      if !sanitized.is_empty() {
        emit(sanitized)?;
      }
      clean_start = trimmed_end;
    }
    if trimmed_end == i {
      while i < b.len() {
        let c = b[i];
        i += 1;
        if c == b',' {
          break;
        }
        if c == b'(' {
          let Some(close) = memchr(b')', &b[i..]) else {
            i = b.len();
            break;
          };
          i += close + 1;
        }
      }
    }
  }
  if clean_start < b.len() {
    emit(&src[clean_start..])?;
  }
  Ok(())
}
