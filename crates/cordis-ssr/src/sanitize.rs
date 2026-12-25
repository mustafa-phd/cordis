use crate::http::{is_protocol_relative, is_same_origin_path, lookup_sorted};
use memchr::{memchr, memchr2, memchr3};
use std::prelude::v1::*;

pub(crate) fn lower_ascii<'a>(s: &str, buf: &'a mut [u8; 16]) -> Option<&'a [u8]> {
  let b = s.as_bytes();
  (b.len() <= 16).then(|| {
    for (dst, &c) in buf.iter_mut().zip(b) {
      *dst = c.to_ascii_lowercase();
    }
    &buf[..b.len()]
  })
}

macro_rules! is_ascii_lower {
  ($s:expr, $pat:pat) => {
    lower_ascii($s, &mut [0; 16]).is_some_and(|l| matches!(l, $pat))
  };
}

pub(crate) fn has_ascii_prefix(s: &str, prefix: &[u8]) -> bool {
  s.as_bytes().get(..prefix.len()).is_some_and(|h| h.eq_ignore_ascii_case(prefix))
}

#[inline]
pub(crate) fn is_boundary_byte(c: u8) -> bool {
  c.is_ascii_whitespace() || matches!(c, b'/' | b'>')
}

fn is_tag_boundary(s: &str, n: usize, allow_eof: bool) -> bool {
  s.as_bytes().get(n).map_or(allow_eof, |&c| is_boundary_byte(c))
}

pub(crate) fn is_tag_match(s: &str, pre: &str, tag: &[u8], allow_eof: bool) -> bool {
  s.strip_prefix(pre).is_some_and(|a| has_ascii_prefix(a, tag) && is_tag_boundary(a, tag.len(), allow_eof))
}

pub(crate) fn allowlisted_fragment_tag(tag: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &[
    "a", "abbr", "address", "article", "aside", "b", "bdi", "bdo", "blockquote", "br", "caption", "cite", "code", "col", "colgroup", "data", "dd", "del", "details", "dfn", "div", "dl", "dt", "em",
    "figcaption", "figure", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "i", "img", "ins", "kbd", "li", "main", "mark", "nav", "ol", "p", "picture", "pre", "q", "rp",
    "rt", "ruby", "s", "samp", "search", "section", "small", "span", "strong", "sub", "summary", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "time", "tr", "u", "ul", "var", "wbr",
  ];
  lookup_sorted(tag, ALLOWED)
}

pub(crate) fn allowlisted_link_rel(rel: &str) -> Option<&'static str> {
  lookup_sorted(rel, &["alternate", "author", "canonical", "dns-prefetch", "help", "icon", "license", "next", "nofollow", "noopener", "noreferrer", "preconnect", "prev"])
}

const MAX_META_KEY_LEN: usize = 64;

fn is_meta_key_suffix_valid(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

fn clean_meta_key(s: &str) -> Option<&str> {
  if s.bytes().any(|b| b < 0x20 || b == 0x7F) {
    return None;
  }
  let t = s.trim_matches(' ');
  (!t.is_empty() && t.len() <= MAX_META_KEY_LEN && !t.bytes().any(|b| b == b' ')).then_some(t)
}

fn has_meta_prefix(t: &str, prefixes: &[&[u8]]) -> bool {
  prefixes.iter().any(|&p| has_ascii_prefix(t, p) && is_meta_key_suffix_valid(&t[p.len()..]))
}

pub(crate) fn allowlisted_meta_name(name: &str) -> Option<&str> {
  const EXACT: &[&str] =
    &["application-name", "author", "color-scheme", "creator", "description", "format-detection", "generator", "googlebot", "keywords", "publisher", "rating", "robots", "theme-color", "viewport"];
  const PREFIXES: &[&[u8]] = &[b"twitter:", b"og:", b"article:", b"book:", b"profile:", b"music:", b"video:", b"dc.", b"apple-mobile-web-app-"];
  let t = clean_meta_key(name)?;
  (lookup_sorted(t, EXACT).is_some() || has_meta_prefix(t, PREFIXES)).then_some(t)
}

pub(crate) fn allowlisted_meta_property(property: &str) -> Option<&str> {
  const PREFIXES: &[&[u8]] = &[b"og:", b"article:", b"book:", b"profile:", b"music:", b"video:", b"product:", b"twitter:", b"fb:"];
  let t = clean_meta_key(property)?;
  has_meta_prefix(t, PREFIXES).then_some(t)
}

fn is_http_or_https_url(url: &str) -> bool {
  (has_ascii_prefix(url, b"https://") || has_ascii_prefix(url, b"http://")) && !url.bytes().any(|b| b <= 0x20 || b == 0x7F)
}

pub(crate) fn sanitize_head_link_url<'a>(canonical_rel: &str, url: &'a str) -> Option<&'a str> {
  let t = url.trim_matches(|c: char| (c as u32) <= 0x20);
  if t.is_empty() {
    return None;
  }
  if matches!(canonical_rel, "dns-prefetch" | "preconnect") {
    return is_same_origin_path(t).then_some(t);
  }
  if is_same_origin_path(t) || is_http_or_https_url(t) {
    return Some(t);
  }
  if is_protocol_relative(t) {
    return Some("about:blank");
  }
  if let Some(i) = t.find([':', '/', '?', '#'])
    && t.as_bytes()[i] == b':'
  {
    return (!is_safe_url_scheme(&t[..i])).then_some("about:blank");
  }
  None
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
  fn eq(&self, other: &Self) -> bool {
    self.at == other.at
      && self.ident_len == other.ident_len
      && self.wait == other.wait
      && (self.ident_len == 0 || self.ident_len == u8::MAX || self.ident[..self.ident_len as usize] == other.ident[..other.ident_len as usize])
  }
}

impl Eq for CssTokenMatcher {}

#[inline]
const fn is_css_ident(c: u8) -> bool {
  c.is_ascii_alphanumeric() || c == b'-'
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
      if n == 0 && !matches!(c, b'-' | b'b' | b'c' | b'd' | b'e' | b'i' | b'j' | b'u' | b'v') {
        self.ident_len = u8::MAX;
        return false;
      }
      if n < self.ident.len() {
        self.ident[n] = c;
        let new_len = n + 1;
        self.ident_len = new_len as u8;
        return match new_len {
          6 => self.at && &self.ident[..6] == b"import",
          7 => self.at && &self.ident[..7] == b"charset",
          12 => &self.ident[..12] == b"-moz-binding",
          _ => false,
        };
      }
      self.ident_len = u8::MAX;
      return false;
    }
    self.at = false;
    if self.wait != 0 {
      if c == self.wait {
        return true;
      }
      if !c.is_ascii_whitespace() {
        self.wait = 0;
      }
    } else if self.ident_len >= 3 && self.ident_len <= self.ident.len() as u8 {
      let expected = match self.ident_len {
        3 if &self.ident[..3] == b"url" => b'(',
        4 if &self.ident[..4] == b"data" => b':',
        8 if matches!(&self.ident[..8], b"vbscript" | b"behavior") => b':',
        9 if &self.ident[..9] == b"image-set" => b'(',
        10 if &self.ident[..10] == b"javascript" => b':',
        10 if &self.ident[..10] == b"expression" => b'(',
        17 if &self.ident[..17] == b"-webkit-image-set" => b'(',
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
fn is_safe_css_tokens_clean(span: &[u8]) -> bool {
  let mut pos = 0;
  while let Some(off) = memchr3(b':', b'(', b'@', &span[pos..]) {
    let at = pos + off;
    match span[at] {
      b':' => {
        if at >= 4 {
          let mut end = at;
          if span[end - 1] <= b' ' {
            while end > 0 && span[end - 1].is_ascii_whitespace() {
              end -= 1;
            }
          }
          if end >= 4 {
            let blocked = match span[end - 1] | 0x20 {
              b'a' => (span[end - 2] | 0x20) == b't' && ends_with_ident_word(span, end, b"data"),
              b'r' => end >= 8 && (span[end - 3] | 0x20) == b'i' && ends_with_ident_word(span, end, b"behavior"),
              b't' => end >= 8 && (span[end - 2] | 0x20) == b'p' && (ends_with_ident_word(span, end, b"vbscript") || ends_with_ident_word(span, end, b"javascript")),
              _ => false,
            };
            if blocked {
              return false;
            }
          }
        }
      }
      b'(' => {
        if at >= 3 {
          let mut end = at;
          if span[end - 1] <= b' ' {
            while end > 0 && span[end - 1].is_ascii_whitespace() {
              end -= 1;
            }
          }
          if end >= 3 {
            let blocked = match span[end - 1] | 0x20 {
              b'l' => (span[end - 2] | 0x20) == b'r' && ends_with_ident_word(span, end, b"url"),
              b'n' => end >= 10 && (span[end - 4] | 0x20) == b's' && ends_with_ident_word(span, end, b"expression"),
              b't' => end >= 9 && (span[end - 2] | 0x20) == b'e' && (ends_with_ident_word(span, end, b"image-set") || ends_with_ident_word(span, end, b"-webkit-image-set")),
              _ => false,
            };
            if blocked {
              return false;
            }
          }
        }
      }
      _ => {
        let rest = &span[at + 1..];
        if rest.len() >= 6 {
          let b0 = rest[0] | 0x20;
          if (b0 == b'i' && rest[..6].eq_ignore_ascii_case(b"import")) || (b0 == b'c' && rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"charset")) {
            return false;
          }
        }
      }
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
    let has_nl = if inner.len() < 32 { inner.iter().any(|&c| c <= 0x0D && matches!(c, b'\n' | b'\r' | b'\x0C')) } else { memchr3(b'\n', b'\r', b'\x0C', inner).is_some() };
    if has_nl {
      return None;
    }
    pos = close + 1;
  }
  Some(span.len())
}

#[inline]
fn is_safe_head_style_clean(span: &[u8]) -> bool {
  scan_css_quotes_clean(span, false).is_some() && is_safe_css_tokens_clean(span)
}

pub(crate) fn is_safe_head_style(css: &str) -> bool {
  let b = css.as_bytes();
  let (mut spaced, mut stripped, mut has_comment, mut quote, mut i) = (CssTokenMatcher::new(), CssTokenMatcher::new(), false, 0u8, 0usize);
  while i < b.len() {
    if quote == 0 && !has_comment && spaced.is_idle() {
      match find_css_special_or_nul(&b[i..]) {
        Err(()) => return false,
        Ok(None) => return is_safe_head_style_clean(&b[i..]),
        Ok(Some(rel)) if rel >= 16 => {
          let Some(mut safe_end) = scan_css_quotes_clean(&b[i..i + rel], true) else {
            return false;
          };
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
      if !has_comment {
        (stripped, has_comment) = (spaced, true);
      }
      if spaced.feed(b' ') {
        return false;
      }
      if spaced == stripped {
        has_comment = false;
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
    if has_comment {
      if stripped.feed(ch) {
        return false;
      }
      if spaced == stripped {
        has_comment = false;
      }
    }
  }
  quote == 0
}

fn decode_css_escape(b: &[u8], i: &mut usize) -> Result<Option<u8>, ()> {
  if matches!(b[*i], b'\n' | b'\r' | b'\x0C') {
    *i += 1 + usize::from(b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    return Ok(None);
  }
  if b[*i].is_ascii_hexdigit() {
    let end = (*i + 6).min(b.len());
    let mut val = 0u32;
    while *i < end && b[*i].is_ascii_hexdigit() {
      let c = b[*i];
      val = (val << 4) | u32::from(if c.is_ascii_digit() { c - b'0' } else { c.to_ascii_lowercase() - b'a' + 10 });
      *i += 1;
    }
    if b.get(*i).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
      *i += 1 + usize::from(b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    }
    return (val != 0).then(|| Some(if val < 0x80 { (val as u8).to_ascii_lowercase() } else { 0xFF })).ok_or(());
  }
  let out = b[*i].to_ascii_lowercase();
  *i += 1;
  Ok(Some(out))
}

pub(crate) fn allowlisted_charset(charset: &str) -> Option<&'static str> {
  lookup_sorted(charset, &["iso-8859-1", "us-ascii", "utf-8", "windows-1252"])
}

pub(crate) fn allowlisted_http_equiv(directive: &str) -> Option<&'static str> {
  lookup_sorted(directive, &["content-language", "x-dns-prefetch-control", "x-ua-compatible"])
}

pub fn is_blocked_fragment_id(val: &str) -> bool {
  const BLOCKED_DOM_GLOBALS: &[&str] = &[
    "__proto__", "activeelement", "addeventlistener", "array", "atob", "body", "boolean", "caches", "cancelidlecallback", "cleartimeout", "constructor", "cookie", "createelement", "crypto",
    "currentscript", "customelements", "defaultview", "document", "documentelement", "domain", "eval", "fetch", "forms", "frames", "function", "getelementbyid", "hasownproperty", "head", "history",
    "images", "implementation", "indexeddb", "intersectionobserver", "links", "localstorage", "location", "map", "matchmedia", "navigator", "number", "object", "opener", "parent", "promise",
    "prototype", "proxy", "queryselector", "queryselectorall", "readystate", "referrer", "reflect", "requestidlecallback", "screen", "scripts", "self", "sessionstorage", "set", "settimeout",
    "string", "stylesheets", "symbol", "title", "top", "tostring", "url", "valueof", "window",
  ];
  const MAX_LEN: usize = {
    let mut m = 0usize;
    let mut i = 0usize;
    while i < BLOCKED_DOM_GLOBALS.len() {
      let l = BLOCKED_DOM_GLOBALS[i].len();
      if l > m {
        m = l;
      }
      i += 1;
    }
    m
  };
  let t = val.trim();
  let b = t.as_bytes();
  if b.is_empty() {
    return true;
  }
  match b[0] {
    b'c' | b'C' if has_ascii_prefix(t, b"cordis-") || t.eq_ignore_ascii_case("cordis") => return true,
    b'$' if has_ascii_prefix(t, b"$cordis") => return true,
    _ => {}
  }
  if b.len() < 3 || b.len() > MAX_LEN || b.iter().any(|&c| !c.is_ascii_alphabetic() && c != b'_') {
    return false;
  }
  lookup_sorted(t, BLOCKED_DOM_GLOBALS).is_some()
}

pub fn is_reserved_cordis_attr(n: &str) -> bool {
  has_ascii_prefix(n, b"data-cordis")
}

pub(crate) fn is_allowed_fragment_attr_pair(k: &str, v: &str) -> bool {
  if !valid_name(k) || is_reserved_cordis_attr(k) {
    return false;
  }
  if k.eq_ignore_ascii_case("id") {
    return !is_blocked_fragment_id(v);
  }
  is_allowed_fragment_attr(k) || has_ascii_prefix(k, b"data-") || has_ascii_prefix(k, b"aria-")
}

const NAME_CHAR_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':') {
      t[i] = 1;
    }
    i += 1;
  }
  t
};

#[inline]
pub(crate) fn valid_name(n: &str) -> bool {
  let b = n.as_bytes();
  !b.is_empty() && b.iter().all(|&c| NAME_CHAR_LUT[c as usize] != 0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttrKind {
  Blocked,
  DomId,
  Url,
  Srcset,
  Normal,
}

#[inline]
pub(crate) fn classify_attr(n: &str) -> AttrKind {
  if !valid_name(n) {
    return AttrKind::Blocked;
  }
  let b = n.as_bytes();
  let b0 = b[0] | 0x20;
  if b.len() > 2 && b0 == b'o' && (b[1] | 0x20) == b'n' {
    return AttrKind::Blocked;
  }
  if b.len() >= 11 && b0 == b'd' && b[..11].eq_ignore_ascii_case(b"data-cordis") {
    return AttrKind::Blocked;
  }
  match b.len() {
    2 if b0 == b'i' && (b[1] | 0x20) == b'd' => AttrKind::DomId,
    3 if b0 == b's' && b.eq_ignore_ascii_case(b"src") => AttrKind::Url,
    4 => match b0 {
      b'n' if b.eq_ignore_ascii_case(b"name") => AttrKind::DomId,
      b'h' if b.eq_ignore_ascii_case(b"href") => AttrKind::Url,
      b'c' if b.eq_ignore_ascii_case(b"cite") => AttrKind::Url,
      b'd' if b.eq_ignore_ascii_case(b"data") => AttrKind::Url,
      _ => AttrKind::Normal,
    },
    6 => match b0 {
      b's' if b.eq_ignore_ascii_case(b"srcdoc") => AttrKind::Blocked,
      b's' if b.eq_ignore_ascii_case(b"srcset") => AttrKind::Srcset,
      b'a' if b.eq_ignore_ascii_case(b"action") => AttrKind::Url,
      b'p' if b.eq_ignore_ascii_case(b"poster") => AttrKind::Url,
      _ => AttrKind::Normal,
    },
    10 => match b0 {
      b'f' if b.eq_ignore_ascii_case(b"formaction") => AttrKind::Url,
      b'x' if b.eq_ignore_ascii_case(b"xlink:href") => AttrKind::Url,
      b'b' if b.eq_ignore_ascii_case(b"background") => AttrKind::Url,
      _ => AttrKind::Normal,
    },
    11 if b0 == b'i' && b.eq_ignore_ascii_case(b"imagesrcset") => AttrKind::Srcset,
    _ => AttrKind::Normal,
  }
}

#[derive(Clone, Copy)]
pub(crate) struct TagFlags(u8);

impl TagFlags {
  const VALID: u8 = 1 << 0;
  const VOID: u8 = 1 << 1;
  const RAWTEXT_OR_RCDATA: u8 = 1 << 2;
  const SPECIAL_TMPL: u8 = 1 << 3;
  const HEAD: u8 = 1 << 4;
  const PLAINTEXT: u8 = 1 << 5;

  #[inline]
  pub(crate) const fn is_valid(self) -> bool {
    (self.0 & Self::VALID) != 0
  }
  #[inline]
  pub(crate) const fn is_void(self) -> bool {
    (self.0 & Self::VOID) != 0
  }
  #[inline]
  pub(crate) const fn is_rawtext_or_rcdata(self) -> bool {
    (self.0 & Self::RAWTEXT_OR_RCDATA) != 0
  }
  #[inline]
  pub(crate) const fn is_special_tmpl(self) -> bool {
    (self.0 & Self::SPECIAL_TMPL) != 0
  }
  #[inline]
  pub(crate) const fn is_head(self) -> bool {
    (self.0 & Self::HEAD) != 0
  }
  #[inline]
  pub(crate) const fn is_plaintext(self) -> bool {
    (self.0 & Self::PLAINTEXT) != 0
  }
}

#[inline]
pub(crate) fn classify_tag(tag: &str) -> TagFlags {
  if !valid_name(tag) {
    return TagFlags(0);
  }
  let b = tag.as_bytes();
  let b0 = b[0] | 0x20;
  let mut f = TagFlags::VALID;
  match b.len() {
    2 if (b0 == b'b' || b0 == b'h') && (b[1] | 0x20) == b'r' => f |= TagFlags::VOID,
    3 => match b0 {
      b'i' if b.eq_ignore_ascii_case(b"img") => f |= TagFlags::VOID,
      b'c' if b.eq_ignore_ascii_case(b"col") => f |= TagFlags::VOID,
      b'w' if b.eq_ignore_ascii_case(b"wbr") => f |= TagFlags::VOID,
      b's' if b.eq_ignore_ascii_case(b"svg") => f |= TagFlags::SPECIAL_TMPL,
      b'x' if b.eq_ignore_ascii_case(b"xmp") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL,
      _ => {}
    },
    4 => match b0 {
      b'h' if b.eq_ignore_ascii_case(b"head") => f |= TagFlags::HEAD,
      b'm' if b.eq_ignore_ascii_case(b"meta") => f |= TagFlags::VOID,
      b'm' if b.eq_ignore_ascii_case(b"math") => f |= TagFlags::SPECIAL_TMPL,
      b'l' if b.eq_ignore_ascii_case(b"link") => f |= TagFlags::VOID,
      b'a' if b.eq_ignore_ascii_case(b"area") => f |= TagFlags::VOID,
      b'b' if b.eq_ignore_ascii_case(b"base") => f |= TagFlags::VOID,
      _ => {}
    },
    5 => match b0 {
      b'i' if b.eq_ignore_ascii_case(b"input") => f |= TagFlags::VOID,
      b'e' if b.eq_ignore_ascii_case(b"embed") => f |= TagFlags::VOID,
      b't' if b.eq_ignore_ascii_case(b"track") => f |= TagFlags::VOID,
      b't' if b.eq_ignore_ascii_case(b"title") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL,
      b's' if b.eq_ignore_ascii_case(b"style") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL,
      _ => {}
    },
    6 => match b0 {
      b's' if b.eq_ignore_ascii_case(b"source") => f |= TagFlags::VOID,
      b's' if b.eq_ignore_ascii_case(b"script") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL,
      b'i' if b.eq_ignore_ascii_case(b"iframe") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL,
      _ => {}
    },
    7 if b0 == b'n' && b.eq_ignore_ascii_case(b"noembed") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL,
    8 => match b0 {
      b't' if b.eq_ignore_ascii_case(b"textarea") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL,
      b't' if b.eq_ignore_ascii_case(b"template") => f |= TagFlags::SPECIAL_TMPL,
      b'n' if b.eq_ignore_ascii_case(b"noframes") || b.eq_ignore_ascii_case(b"noscript") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL,
      _ => {}
    },
    9 if b0 == b'p' && b.eq_ignore_ascii_case(b"plaintext") => f |= TagFlags::RAWTEXT_OR_RCDATA | TagFlags::SPECIAL_TMPL | TagFlags::PLAINTEXT,
    _ => {}
  }
  TagFlags(f)
}

macro_rules! preds { ($($v:vis fn $f:ident($a:ident) = $e:expr;)*) => {$( $v fn $f($a: &str) -> bool { $e } )*}; }
preds!(
  fn is_allowed_fragment_attr(n) = is_ascii_lower!(n, b"alt" | b"class" | b"href" | b"id" | b"rel" | b"role" | b"src" | b"srcset" | b"target" | b"title");
  fn is_safe_url_scheme(s) = is_ascii_lower!(s, b"http" | b"https" | b"mailto" | b"tel");
  pub fn is_void_tag(t) = match t.len() {
    2 => t.eq_ignore_ascii_case("br") || t.eq_ignore_ascii_case("hr"),
    3 => matches!(t.as_bytes()[0] | 0x20, b'c' | b'i' | b'w') && (t.eq_ignore_ascii_case("col") || t.eq_ignore_ascii_case("img") || t.eq_ignore_ascii_case("wbr")),
    4 => matches!(t.as_bytes()[0] | 0x20, b'a' | b'b' | b'l' | b'm') && (t.eq_ignore_ascii_case("area") || t.eq_ignore_ascii_case("base") || t.eq_ignore_ascii_case("link") || t.eq_ignore_ascii_case("meta")),
    5 => matches!(t.as_bytes()[0] | 0x20, b'e' | b'i' | b't') && (t.eq_ignore_ascii_case("embed") || t.eq_ignore_ascii_case("input") || t.eq_ignore_ascii_case("track")),
    6 => t.eq_ignore_ascii_case("source"),
    _ => false,
  };
  pub fn is_raw_text_tag(t) = is_ascii_lower!(t, b"style" | b"script" | b"textarea" | b"title" | b"xmp" | b"noembed" | b"noframes" | b"plaintext");
  pub(crate) fn is_rawtext_or_rcdata_tag(t) = is_ascii_lower!(t, b"textarea" | b"style" | b"script" | b"title" | b"xmp" | b"iframe" | b"noembed" | b"noframes" | b"noscript" | b"plaintext");
  pub fn is_url_attr(n) = is_ascii_lower!(n, b"src" | b"href" | b"cite" | b"data" | b"action" | b"poster" | b"formaction" | b"xlink:href" | b"background");
  pub fn is_event_handler_attr(n) = n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on");
  pub fn is_dom_id_attr(n) = n.eq_ignore_ascii_case("id") || n.eq_ignore_ascii_case("name");
  pub fn is_srcdoc_attr(n) = n.eq_ignore_ascii_case("srcdoc");
  pub fn is_srcset_attr(n) = n.eq_ignore_ascii_case("srcset") || n.eq_ignore_ascii_case("imagesrcset");
);

#[inline]
pub(crate) fn sanitize_url_slice(url: &str) -> &str {
  let b = url.as_bytes();
  let mut start = 0usize;
  while start < b.len() && b[start] <= 0x20 {
    start += 1;
  }
  let t = &url[start..];
  let tb = t.as_bytes();
  if tb.starts_with(b"https://") || tb.starts_with(b"http://") {
    return t;
  }
  if is_protocol_relative(t) {
    return "about:blank";
  }
  for (i, &c) in tb.iter().enumerate() {
    match c {
      b':' => return if is_safe_url_scheme(&t[..i]) { t } else { "about:blank" },
      b'/' | b'?' | b'#' => return t,
      _ => {}
    }
  }
  t
}

#[inline]
pub(crate) fn sanitize_island_module_url(url: &str) -> Option<&str> {
  let s = sanitize_url_slice(url);
  if s.is_empty() || s == "about:blank" {
    return None;
  }
  for (i, &c) in s.as_bytes().iter().enumerate() {
    match c {
      b':' => {
        let scheme = &s[..i];
        return (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")).then_some(s);
      }
      b'/' | b'?' | b'#' => return Some(s),
      _ => {}
    }
  }
  Some(s)
}

pub fn visit_sanitized_url_attr<E>(url: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  let s = sanitize_url_slice(url);
  if !s.is_empty() {
    emit(s)?;
  }
  Ok(())
}

fn srcset_descriptor_end(t: &str) -> usize {
  let (b, mut i) = (t.as_bytes(), 0);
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

pub fn visit_sanitized_srcset_attr<E>(mut r: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  let mut send = |s: &str| if s.is_empty() { Ok(()) } else { emit(s) };
  while !r.is_empty() {
    let (w, rest) = r.split_at(r.find(|c: char| !c.is_ascii_whitespace() && c != ',').unwrap_or(r.len()));
    send(w)?;
    if rest.is_empty() {
      break;
    }
    let (u, t) = rest.split_at(rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len()));
    let trimmed = u.trim_end_matches(',');
    send(sanitize_url_slice(trimmed))?;
    send(&u[trimmed.len()..])?;
    let end = if trimmed.len() < u.len() { 0 } else { srcset_descriptor_end(t) };
    send(&t[..end])?;
    r = &t[end..];
  }
  Ok(())
}
