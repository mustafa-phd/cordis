use crate::fragment::HeadElement;
use crate::http::{allowlisted_crossorigin, allowlisted_preload_as, is_protocol_relative, is_same_origin_path, lookup_sorted};
use memchr::{memchr, memchr2, memchr3};
use std::prelude::v1::*;

#[inline]
pub(crate) fn has_ascii_prefix(s: &str, prefix: &[u8]) -> bool {
  s.as_bytes().get(..prefix.len()).is_some_and(|h| h.eq_ignore_ascii_case(prefix))
}

#[inline]
pub(crate) fn is_boundary_byte(c: u8) -> bool {
  c.is_ascii_whitespace() || matches!(c, b'/' | b'>')
}

#[inline]
pub(crate) fn is_tag_match(s: &str, pre: &str, tag: &[u8], allow_eof: bool) -> bool {
  s.strip_prefix(pre).is_some_and(|a| has_ascii_prefix(a, tag) && a.as_bytes().get(tag.len()).map_or(allow_eof, |&c| is_boundary_byte(c)))
}

#[inline]
pub(crate) fn allowlisted_fragment_tag(tag: &str) -> Option<&'static str> {
  const TAGS: &[&str] = &[
    "a", "abbr", "address", "article", "aside", "b", "bdi", "bdo", "blockquote", "br", "caption", "cite", "code", "col", "colgroup", "data", "dd", "del", "details", "dfn", "div", "dl", "dt", "em",
    "figcaption", "figure", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "i", "img", "ins", "kbd", "li", "main", "mark", "nav", "ol", "p", "picture", "pre", "q", "rp",
    "rt", "ruby", "s", "samp", "search", "section", "small", "span", "strong", "sub", "summary", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "time", "tr", "u", "ul", "var", "wbr",
  ];
  lookup_sorted(tag, TAGS)
}

fn clean_meta_key(s: &str) -> Option<&str> {
  if s.bytes().any(|b| b < 0x20 || b == 0x7F) {
    return None;
  }
  let t = s.trim_matches(' ');
  (!t.is_empty() && t.len() <= 64 && !t.as_bytes().contains(&b' ')).then_some(t)
}

fn has_meta_prefix(t: &str, prefixes: &[&[u8]]) -> bool {
  prefixes.iter().any(|&p| {
    has_ascii_prefix(t, p) && {
      let suf = &t.as_bytes()[p.len()..];
      !suf.is_empty() && suf.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
    }
  })
}

fn allowlisted_meta_name(name: &str) -> Option<&str> {
  const EXACT: &[&str] =
    &["application-name", "author", "color-scheme", "creator", "description", "format-detection", "generator", "googlebot", "keywords", "publisher", "rating", "robots", "theme-color", "viewport"];
  const PREFIXES: &[&[u8]] = &[b"twitter:", b"og:", b"article:", b"book:", b"profile:", b"music:", b"video:", b"dc.", b"apple-mobile-web-app-"];
  clean_meta_key(name).filter(|t| lookup_sorted(t, EXACT).is_some() || has_meta_prefix(t, PREFIXES))
}

fn allowlisted_meta_property(property: &str) -> Option<&str> {
  const PREFIXES: &[&[u8]] = &[b"og:", b"article:", b"book:", b"profile:", b"music:", b"video:", b"product:", b"twitter:", b"fb:"];
  clean_meta_key(property).filter(|t| has_meta_prefix(t, PREFIXES))
}

#[inline]
fn url_scheme(s: &str) -> Option<&str> {
  for (i, &c) in s.as_bytes().iter().enumerate() {
    match c {
      b':' => return Some(&s[..i]),
      b'/' | b'?' | b'#' => return None,
      _ => {}
    }
  }
  None
}

fn sanitize_head_link_url<'a>(canonical_rel: &str, url: &'a str) -> Option<&'a str> {
  let t = url.trim_matches(|c: char| (c as u32) <= 0x20);
  if t.is_empty() {
    return None;
  }
  if matches!(canonical_rel, "dns-prefetch" | "preconnect") {
    return is_same_origin_path(t).then_some(t);
  }
  if is_same_origin_path(t) || ((has_ascii_prefix(t, b"https://") || has_ascii_prefix(t, b"http://")) && !t.bytes().any(|b| b <= 0x20 || b == 0x7F)) {
    return Some(t);
  }
  if is_protocol_relative(t) {
    return Some("about:blank");
  }
  url_scheme(t).and_then(|scheme| (!is_safe_url_scheme(scheme)).then_some("about:blank"))
}

#[derive(Clone, Copy)]
struct CssTokenMatcher {
  at: bool,
  ident_len: u8,
  wait: u8,
  ident: [u8; 17],
}

impl PartialEq for CssTokenMatcher {
  #[inline]
  fn eq(&self, o: &Self) -> bool {
    (self.at, self.ident_len, self.wait) == (o.at, o.ident_len, o.wait)
      && (self.ident_len == 0 || self.ident_len == u8::MAX || self.ident[..self.ident_len as usize] == o.ident[..o.ident_len as usize])
  }
}

impl Eq for CssTokenMatcher {}

#[inline]
const fn is_css_ident(c: u8) -> bool {
  c.is_ascii_alphanumeric() || c == b'-'
}

#[inline]
fn is_blocked_ident_prefix(at: bool, prefix: &[u8]) -> bool {
  match prefix[0] {
    b'u' => b"url".starts_with(prefix),
    b'd' => b"data".starts_with(prefix),
    b'v' => b"vbscript".starts_with(prefix),
    b'b' => b"behavior".starts_with(prefix),
    b'j' => b"javascript".starts_with(prefix),
    b'e' => b"expression".starts_with(prefix),
    b'c' => at && b"charset".starts_with(prefix),
    b'i' => b"image-set".starts_with(prefix) || (at && b"import".starts_with(prefix)),
    b'-' => b"-moz-binding".starts_with(prefix) || b"-webkit-image-set".starts_with(prefix),
    _ => false,
  }
}

impl CssTokenMatcher {
  const fn new() -> Self {
    Self { at: false, ident_len: 0, wait: 0, ident: [0; 17] }
  }
  #[inline]
  const fn is_idle(&self) -> bool {
    !self.at && self.ident_len == 0 && self.wait == 0
  }
  #[inline]
  fn feed(&mut self, c: u8) -> bool {
    if c == b'@' {
      (self.at, self.ident_len, self.wait) = (true, 0, 0);
      return false;
    }
    if is_css_ident(c) {
      self.wait = 0;
      let n = self.ident_len as usize;
      if n >= self.ident.len() {
        self.ident_len = u8::MAX;
        return false;
      }
      self.ident[n] = c;
      let len = n + 1;
      if !is_blocked_ident_prefix(self.at, &self.ident[..len]) {
        self.ident_len = u8::MAX;
        return false;
      }
      self.ident_len = len as u8;
      return match len {
        6 => self.at && &self.ident[..6] == b"import",
        7 => self.at && &self.ident[..7] == b"charset",
        12 => &self.ident[..12] == b"-moz-binding",
        _ => false,
      };
    }
    self.at = false;
    if self.wait != 0 {
      if c == self.wait {
        return true;
      }
      if !c.is_ascii_whitespace() {
        self.wait = 0;
      }
    } else if (3..=17).contains(&self.ident_len) {
      let expected = match &self.ident[..self.ident_len as usize] {
        b"url" | b"image-set" | b"expression" | b"-webkit-image-set" => b'(',
        b"data" | b"vbscript" | b"behavior" | b"javascript" => b':',
        _ => 0,
      };
      if expected != 0 {
        if c == expected {
          return true;
        }
        if c.is_ascii_whitespace() {
          self.wait = expected;
        }
      }
    }
    self.ident_len = 0;
    false
  }
}

#[inline]
fn find_css_comment_end(bytes: &[u8]) -> Option<usize> {
  let mut pos = 0;
  while let Some(off) = memchr(b'*', &bytes[pos..]) {
    let star = pos + off;
    if bytes.get(star + 1) == Some(&b'/') {
      return Some(star);
    }
    pos = star + 1;
  }
  None
}

#[inline]
fn find_css_special_or_nul(bytes: &[u8]) -> Result<Option<usize>, ()> {
  let mut pos = 0;
  while let Some(off) = memchr3(0, b'/', b'\\', &bytes[pos..]) {
    let idx = pos + off;
    match bytes[idx] {
      0 => return Err(()),
      b'\\' => return Ok(Some(idx)),
      _ if bytes.get(idx + 1) == Some(&b'*') => return Ok(Some(idx)),
      _ => pos = idx + 1,
    }
  }
  Ok(None)
}

#[inline]
fn ends_with_ident_word(span: &[u8], end: usize, word: &[u8]) -> bool {
  end >= word.len() && span[end - word.len()..end].eq_ignore_ascii_case(word) && (end == word.len() || !is_css_ident(span[end - word.len() - 1]))
}

#[inline]
fn trim_end_ws(span: &[u8], mut end: usize) -> usize {
  while end > 0 && span[end - 1].is_ascii_whitespace() {
    end -= 1;
  }
  end
}

#[inline]
fn is_safe_css_tokens_clean(span: &[u8]) -> bool {
  let mut pos = 0;
  while let Some(off) = memchr3(b':', b'(', b'@', &span[pos..]) {
    let at = pos + off;
    let blocked = match span[at] {
      b':' if at >= 4 => {
        let end = trim_end_ws(span, at);
        end >= 4
          && match span[end - 1] | 0x20 {
            b'a' => (span[end - 2] | 0x20) == b't' && ends_with_ident_word(span, end, b"data"),
            b'r' => end >= 8 && (span[end - 3] | 0x20) == b'i' && ends_with_ident_word(span, end, b"behavior"),
            b't' => end >= 8 && (span[end - 2] | 0x20) == b'p' && (ends_with_ident_word(span, end, b"vbscript") || ends_with_ident_word(span, end, b"javascript")),
            _ => false,
          }
      }
      b'(' if at >= 3 => {
        let end = trim_end_ws(span, at);
        end >= 3
          && match span[end - 1] | 0x20 {
            b'l' => (span[end - 2] | 0x20) == b'r' && ends_with_ident_word(span, end, b"url"),
            b'n' => end >= 10 && (span[end - 4] | 0x20) == b's' && ends_with_ident_word(span, end, b"expression"),
            b't' => end >= 9 && (span[end - 2] | 0x20) == b'e' && (ends_with_ident_word(span, end, b"image-set") || ends_with_ident_word(span, end, b"-webkit-image-set")),
            _ => false,
          }
      }
      b'@' => {
        let rest = &span[at + 1..];
        (rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b"import")) || (rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"charset"))
      }
      _ => false,
    };
    if blocked {
      return false;
    }
    pos = at + 1;
  }
  pos = 0;
  while let Some(off) = memchr2(b'z', b'Z', &span[pos..]) {
    let at = pos + off;
    if at >= 3 && at + 9 <= span.len() && span[at - 3] == b'-' && span[at - 3..at + 9].eq_ignore_ascii_case(b"-moz-binding") && (at == 3 || !is_css_ident(span[at - 4])) {
      return false;
    }
    pos = at + 1;
  }
  true
}

#[inline]
fn scan_css_quotes_clean(span: &[u8], allow_trailing_open: bool) -> Option<usize> {
  let mut pos = 0;
  while let Some(off) = memchr2(b'"', b'\'', &span[pos..]) {
    let open = pos + off;
    let Some(close_rel) = memchr(span[open], &span[open + 1..]) else {
      return allow_trailing_open.then_some(open);
    };
    let close = open + 1 + close_rel;
    let inner = &span[open + 1..close];
    if if inner.len() < 32 { inner.iter().any(|&c| matches!(c, b'\n' | b'\r' | b'\x0C')) } else { memchr3(b'\n', b'\r', b'\x0C', inner).is_some() } {
      return None;
    }
    pos = close + 1;
  }
  Some(span.len())
}

/// Returns `true` if `css` passes strict CSS validation, rejecting exfiltration/script-execution
/// primitives (`url(`, `image-set(`, `-webkit-image-set(`, `expression(`, `@import`, `@charset`,
/// `-moz-binding`, `behavior:`, `javascript:`, `vbscript:`, `data:`), NUL bytes, unclosed comments,
/// and unclosed or multiline strings (including via CSS backslash escapes or comment splitting).
pub fn is_safe_css(css: &str) -> bool {
  let b = css.as_bytes();
  let (mut spaced, mut stripped, mut stripped_len, mut quote, mut i) = (CssTokenMatcher::new(), [CssTokenMatcher::new(); 8], 0usize, 0u8, 0usize);
  while i < b.len() {
    if quote == 0 && stripped_len == 0 && spaced.is_idle() {
      match find_css_special_or_nul(&b[i..]) {
        Err(()) => return false,
        Ok(None) => return scan_css_quotes_clean(&b[i..], false).is_some() && is_safe_css_tokens_clean(&b[i..]),
        Ok(Some(rel)) if rel >= 16 => {
          let Some(mut safe_end) = scan_css_quotes_clean(&b[i..i + rel], true) else { return false };
          while safe_end > 0 {
            let c = b[i + safe_end - 1];
            if matches!(c, b'"' | b'\'') {
              safe_end = 0;
              break;
            }
            if !is_css_ident(c) && !c.is_ascii_whitespace() && c != b'@' {
              break;
            }
            safe_end -= 1;
          }
          if safe_end > 0 {
            if !is_safe_css_tokens_clean(&b[i..i + safe_end]) {
              return false;
            }
            i += safe_end;
          }
        }
        Ok(Some(_)) => {}
      }
    }
    let c = b[i];
    if c == 0 {
      return false;
    }
    if quote == 0 && c == b'/' && b.get(i + 1) == Some(&b'*') {
      let prev = spaced;
      if spaced.feed(b' ') {
        return false;
      }
      if prev != spaced && prev.ident_len != u8::MAX && !stripped[..stripped_len].contains(&prev) {
        if stripped_len == stripped.len() {
          return false;
        }
        stripped[stripped_len] = prev;
        stripped_len += 1;
      }
      let Some(end) = find_css_comment_end(&b[i + 2..]) else { return false };
      if memchr(0, &b[i + 2..i + 2 + end]).is_some() {
        return false;
      }
      i += end + 4;
      continue;
    }
    if quote != 0 && matches!(c, b'\n' | b'\r' | b'\x0C') {
      return false;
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
      if quote == 0 && matches!(c, b'"' | b'\'') {
        quote = c;
      } else if quote == c {
        quote = 0;
      }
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
      if !m.is_idle() && m.ident_len != u8::MAX && m != spaced && !stripped[..w].contains(&m) {
        stripped[w] = m;
        w += 1;
      }
    }
    stripped_len = w;
  }
  quote == 0
}

fn decode_css_escape(b: &[u8], i: &mut usize) -> Result<Option<u8>, ()> {
  if matches!(b[*i], b'\n' | b'\r' | b'\x0C') {
    *i += 1 + usize::from(b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    return Ok(None);
  }
  if b[*i] == 0 {
    return Err(());
  }
  if b[*i].is_ascii_hexdigit() {
    let (end, mut val) = ((*i + 6).min(b.len()), 0u32);
    while *i < end && b[*i].is_ascii_hexdigit() {
      let c = b[*i];
      val = (val << 4) | u32::from(if c.is_ascii_digit() { c - b'0' } else { (c | 0x20) - b'a' + 10 });
      *i += 1;
    }
    if b.get(*i).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
      *i += 1 + usize::from(b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    }
    let is_disallowed_ctrl = val == 0 || (val < 0x20 && !matches!(val, 0x09 | 0x0A | 0x0C | 0x0D)) || val == 0x7F;
    return (!is_disallowed_ctrl).then(|| Some(if val < 0x80 { (val as u8).to_ascii_lowercase() } else { 0xFF })).ok_or(());
  }
  let out = b[*i].to_ascii_lowercase();
  *i += 1;
  Ok(Some(out))
}

#[inline]
pub(crate) fn visit_safe_head_element<T>(el: &HeadElement, out: &mut T, on_void: impl FnOnce(&mut T, &'static str, &[(&'static str, &str)]), on_style: impl FnOnce(&mut T, &str)) {
  const LINK_RELS: &[&str] = &["alternate", "author", "canonical", "dns-prefetch", "help", "icon", "license", "next", "nofollow", "noopener", "noreferrer", "preconnect", "prev"];
  const CHARSETS: &[&str] = &["iso-8859-1", "us-ascii", "utf-8", "windows-1252"];
  const HTTP_EQUIVS: &[&str] = &["content-language", "x-dns-prefetch-control", "x-ua-compatible"];
  match el {
    HeadElement::Meta { name, content } => {
      if let Some(n) = allowlisted_meta_name(name) {
        on_void(out, "meta", &[("name", n), ("content", content)]);
      }
    }
    HeadElement::PropertyMeta { property, content } => {
      if let Some(p) = allowlisted_meta_property(property) {
        on_void(out, "meta", &[("property", p), ("content", content)]);
      }
    }
    HeadElement::Charset(cs) => {
      if let Some(c) = lookup_sorted(cs.trim(), CHARSETS) {
        on_void(out, "meta", &[("charset", c)]);
      }
    }
    HeadElement::HttpEquiv { http_equiv, content } => {
      if let Some(c) = lookup_sorted(http_equiv.trim(), HTTP_EQUIVS) {
        on_void(out, "meta", &[("http-equiv", c), ("content", content)]);
      }
    }
    HeadElement::Link { rel, href } => {
      if let Some(r) = lookup_sorted(rel.trim(), LINK_RELS)
        && let Some(h) = sanitize_head_link_url(r, href)
      {
        on_void(out, "link", &[("rel", r), ("href", h)]);
      }
    }
    HeadElement::Style(css) if is_safe_css(css) => on_style(out, css),
    HeadElement::Preload { href, as_type, crossorigin } => {
      let trimmed = href.trim();
      let Some(as_val) = allowlisted_preload_as(as_type.trim()).filter(|&a| a != "script" && is_same_origin_path(trimmed)) else { return };
      let mut attrs = [("rel", "preload"), ("href", trimmed), ("as", as_val), ("crossorigin", "")];
      let len = match crossorigin.as_deref() {
        None => 3,
        Some(co) => match allowlisted_crossorigin(co.trim()) {
          Some(c) => {
            attrs[3].1 = c;
            4
          }
          None => return,
        },
      };
      on_void(out, "link", &attrs[..len]);
    }
    HeadElement::Style(_) => {}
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
  if b.is_empty() {
    return true;
  }
  match b[0] {
    b'c' | b'C' if has_ascii_prefix(t, b"cordis-") || t.eq_ignore_ascii_case("cordis") => return true,
    b'$' if has_ascii_prefix(t, b"$cordis") => return true,
    _ => {}
  }
  b.len() >= 3 && b.len() <= 20 && b.iter().all(|&c| c.is_ascii_alphabetic() || c == b'_') && lookup_sorted(t, BLOCKED_DOM_GLOBALS).is_some()
}

pub fn is_reserved_cordis_attr(n: &str) -> bool {
  has_ascii_prefix(n, b"data-cordis")
}

#[inline]
pub(crate) fn allowlisted_fragment_attr_key(k: &str, v: &str) -> Option<Option<&'static str>> {
  if !valid_name(k) || is_reserved_cordis_attr(k) {
    return None;
  }
  let b = k.as_bytes();
  let c = match (b.len(), b[0] | 0x20) {
    (2, b'i') if (b[1] | 0x20) == b'd' => return (!is_blocked_fragment_id(v)).then_some(Some("id")),
    (3, b'a') if b.eq_ignore_ascii_case(b"alt") => Some("alt"),
    (3, b'r') if b.eq_ignore_ascii_case(b"rel") => Some("rel"),
    (3, b's') if b.eq_ignore_ascii_case(b"src") => Some("src"),
    (4, b'h') if b.eq_ignore_ascii_case(b"href") => Some("href"),
    (4, b'r') if b.eq_ignore_ascii_case(b"role") => Some("role"),
    (5, b'c') if b.eq_ignore_ascii_case(b"class") => Some("class"),
    (5, b't') if b.eq_ignore_ascii_case(b"title") => Some("title"),
    (6, b's') if b.eq_ignore_ascii_case(b"srcset") => Some("srcset"),
    (6, b't') if b.eq_ignore_ascii_case(b"target") => Some("target"),
    _ => None,
  };
  if c.is_some() {
    Some(c)
  } else if has_ascii_prefix(k, b"data-") || has_ascii_prefix(k, b"aria-") {
    Some(None)
  } else {
    None
  }
}

const NAME_CHAR_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    t[i] = (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')) as u8;
    i += 1;
  }
  t
};

#[inline]
fn valid_name(n: &str) -> bool {
  let b = n.as_bytes();
  !b.is_empty() && b.iter().all(|&c| NAME_CHAR_LUT[c as usize] != 0)
}

#[cold]
#[inline(never)]
fn valid_attr_name_non_ascii(n: &str) -> bool {
  n.chars().all(|c| {
    if c.is_ascii() {
      NAME_CHAR_LUT[c as usize] != 0
    } else {
      let u = c as u32;
      !c.is_control() && !c.is_whitespace() && !(0xFDD0..=0xFDEF).contains(&u) && (u & 0xFFFE) != 0xFFFE
    }
  })
}

#[inline]
fn valid_attr_name(n: &str) -> bool {
  let b = n.as_bytes();
  !b.is_empty() && (b.iter().all(|&c| NAME_CHAR_LUT[c as usize] != 0) || valid_attr_name_non_ascii(n))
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

/// Classifies an HTML attribute name in a single O(1) pass, returning [`AttrKind::Blocked`]
/// for invalid attribute names, event handlers (`on*`), `srcdoc`, and reserved `data-cordis*` names.
#[inline]
pub fn classify_attr(n: &str) -> AttrKind {
  if !valid_attr_name(n) {
    return AttrKind::Blocked;
  }
  let b = n.as_bytes();
  let b0 = b[0] | 0x20;
  if (b.len() > 2 && b0 == b'o' && (b[1] | 0x20) == b'n') || (b.len() >= 11 && b0 == b'd' && b[..11].eq_ignore_ascii_case(b"data-cordis")) {
    return AttrKind::Blocked;
  }
  match (b.len(), b0) {
    (2, b'i') if (b[1] | 0x20) == b'd' => AttrKind::DomId,
    (3, b's') if b.eq_ignore_ascii_case(b"src") => AttrKind::Url,
    (4, b'n') if b.eq_ignore_ascii_case(b"name") => AttrKind::DomId,
    (4, b'h' | b'c' | b'd') if b.eq_ignore_ascii_case(b"href") || b.eq_ignore_ascii_case(b"cite") || b.eq_ignore_ascii_case(b"data") => AttrKind::Url,
    (5, b's') if b.eq_ignore_ascii_case(b"style") => AttrKind::Style,
    (6, b's') if b.eq_ignore_ascii_case(b"srcdoc") => AttrKind::Blocked,
    (6, b's') if b.eq_ignore_ascii_case(b"srcset") => AttrKind::Srcset,
    (6, b'a' | b'p') if b.eq_ignore_ascii_case(b"action") || b.eq_ignore_ascii_case(b"poster") => AttrKind::Url,
    (10, b'f' | b'x' | b'b') if b.eq_ignore_ascii_case(b"formaction") || b.eq_ignore_ascii_case(b"xlink:href") || b.eq_ignore_ascii_case(b"background") => AttrKind::Url,
    (11, b'i') if b.eq_ignore_ascii_case(b"imagesrcset") => AttrKind::Srcset,
    _ => AttrKind::Normal,
  }
}

#[derive(Clone, Copy)]
pub(crate) struct TagFlags(u16);

macro_rules! tag_flag_bits {
  ($($c:ident = $bit:expr => $f:ident;)*) => {
    impl TagFlags {
      $(const $c: u16 = 1 << $bit;)*
      $(#[inline] pub(crate) fn $f(self) -> bool { (self.0 & Self::$c) != 0 })*
      #[inline] pub(crate) fn classify(tag: &str) -> Self { classify_tag(tag) }
    }
  };
}

tag_flag_bits!(
  VALID = 0 => is_valid;
  VOID = 1 => is_void;
  RAWTEXT_OR_RCDATA = 2 => is_rawtext_or_rcdata;
  SPECIAL_TMPL = 3 => is_special_tmpl;
  HEAD = 4 => is_head;
  PLAINTEXT = 5 => is_plaintext;
  HTML = 6 => is_html;
  BODY = 7 => is_body;
  SCRIPT_OR_STYLE = 8 => is_script_or_style;
);

impl TagFlags {
  #[inline]
  pub(crate) fn is_doc_tag(self) -> bool {
    (self.0 & (Self::HTML | Self::BODY | Self::HEAD)) != 0
  }
}

#[inline]
fn classify_tag(tag: &str) -> TagFlags {
  if !valid_name(tag) {
    return TagFlags(0);
  }
  const RAW_TMPL: u16 = TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL;
  let b = tag.as_bytes();
  let extra = match (b.len(), b[0] | 0x20) {
    (2, b'b' | b'h') if (b[1] | 0x20) == b'r' => TagFlags::VOID,
    (3, b'i' | b'c' | b'w') if b.eq_ignore_ascii_case(b"img") || b.eq_ignore_ascii_case(b"col") || b.eq_ignore_ascii_case(b"wbr") => TagFlags::VOID,
    (3, b's') if b.eq_ignore_ascii_case(b"svg") => TagFlags::SPECIAL_TMPL,
    (3, b'x') if b.eq_ignore_ascii_case(b"xmp") => RAW_TMPL,
    (4, b'h') if b.eq_ignore_ascii_case(b"head") => TagFlags::HEAD,
    (4, b'h') if b.eq_ignore_ascii_case(b"html") => TagFlags::HTML,
    (4, b'b') if b.eq_ignore_ascii_case(b"body") => TagFlags::BODY,
    (4, b'm') if b.eq_ignore_ascii_case(b"math") => TagFlags::SPECIAL_TMPL,
    (4, b'm' | b'l' | b'a' | b'b') if b.eq_ignore_ascii_case(b"meta") || b.eq_ignore_ascii_case(b"link") || b.eq_ignore_ascii_case(b"area") || b.eq_ignore_ascii_case(b"base") => TagFlags::VOID,
    (5, b'i' | b'e' | b't') if b.eq_ignore_ascii_case(b"input") || b.eq_ignore_ascii_case(b"embed") || b.eq_ignore_ascii_case(b"track") => TagFlags::VOID,
    (5, b's') if b.eq_ignore_ascii_case(b"style") => RAW_TMPL | TagFlags::SCRIPT_OR_STYLE,
    (5, b't') if b.eq_ignore_ascii_case(b"title") => RAW_TMPL,
    (6, b's') if b.eq_ignore_ascii_case(b"source") => TagFlags::VOID,
    (6, b's') if b.eq_ignore_ascii_case(b"script") => RAW_TMPL | TagFlags::SCRIPT_OR_STYLE,
    (6, b'i') if b.eq_ignore_ascii_case(b"iframe") => RAW_TMPL,
    (7, b'n') if b.eq_ignore_ascii_case(b"noembed") => RAW_TMPL,
    (8, b't') if b.eq_ignore_ascii_case(b"template") => TagFlags::SPECIAL_TMPL,
    (8, b't' | b'n') if b.eq_ignore_ascii_case(b"textarea") || b.eq_ignore_ascii_case(b"noframes") || b.eq_ignore_ascii_case(b"noscript") => RAW_TMPL,
    (9, b'p') if b.eq_ignore_ascii_case(b"plaintext") => RAW_TMPL | TagFlags::PLAINTEXT,
    _ => 0,
  };
  TagFlags(TagFlags::VALID | extra)
}

macro_rules! preds { ($($v:vis fn $f:ident($a:ident) = $e:expr;)*) => {$( #[inline] $v fn $f($a: &str) -> bool { $e } )*}; }
preds!(
  fn is_safe_url_scheme(s) = matches!(s.len(), 3..=6) && (s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("mailto") || s.eq_ignore_ascii_case("tel"));
  pub fn is_void_tag(t) = classify_tag(t).is_void();
  pub fn is_raw_text_tag(t) = classify_tag(t).is_rawtext_or_rcdata() && !t.eq_ignore_ascii_case("iframe") && !t.eq_ignore_ascii_case("noscript");
  pub fn is_url_attr(n) = classify_attr(n) == AttrKind::Url;
  pub fn is_event_handler_attr(n) = n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on");
  pub fn is_dom_id_attr(n) = classify_attr(n) == AttrKind::DomId;
  pub fn is_srcdoc_attr(n) = n.eq_ignore_ascii_case("srcdoc");
  pub fn is_srcset_attr(n) = classify_attr(n) == AttrKind::Srcset;
  pub fn is_style_attr(n) = classify_attr(n) == AttrKind::Style;
);

/// Validates an inline `style` attribute value with [`is_safe_css`] (and rejects `<`), returning
/// `Some(css)` when safe or `None` when the value must be dropped.
#[inline]
pub fn sanitize_style_attr(css: &str) -> Option<&str> {
  (memchr(b'<', css.as_bytes()).is_none() && is_safe_css(css)).then_some(css)
}

/// Visits a sanitized inline `style` attribute value, emitting `css` only if it passes [`is_safe_css`]
/// and is non-empty.
#[inline]
pub fn visit_sanitized_style_attr<E>(css: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  if let Some(s) = sanitize_style_attr(css)
    && !s.is_empty()
  {
    emit(s)?;
  }
  Ok(())
}

#[inline]
pub fn sanitize_url_slice(url: &str) -> &str {
  let b = url.as_bytes();
  let mut start = 0usize;
  while start < b.len() && b[start] <= 0x20 {
    start += 1;
  }
  let t = &url[start..];
  if t.starts_with("https://") || t.starts_with("http://") {
    return t;
  }
  if is_protocol_relative(t) || url_scheme(t).is_some_and(|s| !is_safe_url_scheme(s)) { "about:blank" } else { t }
}

#[inline]
pub(crate) fn sanitize_island_module_url(url: &str) -> Option<&str> {
  let s = sanitize_url_slice(url);
  if s.is_empty() || s == "about:blank" || url_scheme(s).is_some_and(|sc| !sc.eq_ignore_ascii_case("http") && !sc.eq_ignore_ascii_case("https")) { None } else { Some(s) }
}

#[inline]
pub fn visit_sanitized_url_attr<E>(url: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  let s = sanitize_url_slice(url);
  if !s.is_empty() {
    emit(s)?;
  }
  Ok(())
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
  for (j, &c) in rem.iter().enumerate() {
    if c.is_ascii_whitespace() {
      return i + j;
    }
  }
  b.len()
}

#[inline]
fn srcset_descriptor_end_bytes(b: &[u8], mut i: usize) -> usize {
  while let Some(rel) = memchr2(b',', b'(', &b[i..]) {
    i += rel;
    if b[i] == b',' {
      return i + 1;
    }
    let Some(close) = memchr(b')', &b[i + 1..]) else { return b.len() };
    i += close + 2;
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
    let sanitized = sanitize_url_slice(trimmed);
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
      i = srcset_descriptor_end_bytes(b, i);
    }
  }
  if clean_start < b.len() {
    emit(&src[clean_start..])?;
  }
  Ok(())
}
