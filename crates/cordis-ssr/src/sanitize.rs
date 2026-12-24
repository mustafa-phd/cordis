use crate::http::{is_protocol_relative, is_same_origin_path, lookup_sorted};
use memchr::{memchr, memchr2};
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

fn name_len(s: &str) -> usize {
  s.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')).count()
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
  const ALLOWED: &[&str] = &["alternate", "author", "canonical", "dns-prefetch", "help", "icon", "license", "next", "nofollow", "noopener", "noreferrer", "preconnect", "prev"];
  lookup_sorted(rel, ALLOWED)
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
    let scheme = &t[..i];
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("mailto") || scheme.eq_ignore_ascii_case("tel") {
      return None;
    }
    return Some("about:blank");
  }
  None
}

fn is_css_ident_byte(b: u8) -> bool {
  b.is_ascii_alphanumeric() || b == b'-'
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IdentState {
  Ready,
  InIdent(u8),
  Overflow,
  WaitTrailing(u8),
}

#[derive(Clone, Copy)]
struct CssTokenMatcher {
  at_state: u8,
  ident_state: IdentState,
  ident: [u8; 17],
}

impl CssTokenMatcher {
  const fn new() -> Self {
    Self { at_state: 0, ident_state: IdentState::Ready, ident: [0; 17] }
  }

  #[inline]
  fn feed(&mut self, c: u8) -> bool {
    if self.feed_at(c) {
      return true;
    }
    self.feed_ident(c)
  }

  #[inline]
  fn feed_at(&mut self, c: u8) -> bool {
    if c == b'@' {
      self.at_state = 1;
      return false;
    }
    self.at_state = match (self.at_state, c) {
      (1, b'i') => 2,
      (2, b'm') => 3,
      (3, b'p') => 4,
      (4, b'o') => 5,
      (5, b'r') => 6,
      (6, b't') => return true,
      (1, b'c') => 8,
      (8, b'h') => 9,
      (9, b'a') => 10,
      (10, b'r') => 11,
      (11, b's') => 12,
      (12, b'e') => 13,
      (13, b't') => return true,
      _ => 0,
    };
    false
  }

  #[inline]
  fn feed_ident(&mut self, c: u8) -> bool {
    if is_css_ident_byte(c) {
      match self.ident_state {
        IdentState::Ready | IdentState::WaitTrailing(_) => {
          self.ident[0] = c;
          self.ident_state = IdentState::InIdent(1);
        }
        IdentState::InIdent(len) => {
          let n = len as usize;
          if n < self.ident.len() {
            self.ident[n] = c;
            let next = len + 1;
            if next == 12 && &self.ident[..12] == b"-moz-binding" {
              return true;
            }
            self.ident_state = IdentState::InIdent(next);
          } else {
            self.ident_state = IdentState::Overflow;
          }
        }
        IdentState::Overflow => {}
      }
      return false;
    }
    match self.ident_state {
      IdentState::WaitTrailing(expected) => {
        if c == expected {
          return true;
        }
        if !c.is_ascii_whitespace() {
          self.ident_state = IdentState::Ready;
        }
      }
      IdentState::InIdent(len) => {
        let expected = match &self.ident[..len as usize] {
          b"javascript" | b"vbscript" | b"data" | b"behavior" => Some(b':'),
          b"expression" | b"url" | b"image-set" | b"-webkit-image-set" => Some(b'('),
          _ => None,
        };
        if let Some(tc) = expected {
          if c == tc {
            return true;
          }
          self.ident_state = if c.is_ascii_whitespace() { IdentState::WaitTrailing(tc) } else { IdentState::Ready };
        } else {
          self.ident_state = IdentState::Ready;
        }
      }
      IdentState::Ready | IdentState::Overflow => {
        self.ident_state = IdentState::Ready;
      }
    }
    false
  }
}

pub(crate) fn is_safe_head_style(css: &str) -> bool {
  #[derive(Clone, Copy, PartialEq, Eq)]
  enum CssState {
    Normal,
    Comment,
    String(u8),
  }
  let b = css.as_bytes();
  if memchr(0, b).is_some() {
    return false;
  }
  let mut spaced = CssTokenMatcher::new();
  let mut stripped = CssTokenMatcher::new();
  let mut has_comment = false;
  let mut state = CssState::Normal;
  let mut i = 0;
  macro_rules! push_byte {
    ($c:expr) => {{
      let c = $c;
      if spaced.feed(c) || (has_comment && stripped.feed(c)) {
        return false;
      }
    }};
  }
  while i < b.len() {
    match state {
      CssState::Comment => {
        let Some(rel) = memchr(b'*', &b[i..]) else {
          return false;
        };
        i += rel + 1;
        if b.get(i) == Some(&b'/') {
          i += 1;
          state = CssState::Normal;
        }
      }
      CssState::Normal => {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
          if !has_comment {
            stripped = spaced;
            has_comment = true;
          }
          if spaced.feed(b' ') {
            return false;
          }
          i += 2;
          state = CssState::Comment;
        } else if matches!(c, b'"' | b'\'') {
          push_byte!(c);
          state = CssState::String(c);
          i += 1;
        } else if c == b'\\' {
          i += 1;
          if i >= b.len() {
            break;
          }
          match decode_css_escape(b, &mut i) {
            Ok(Some(decoded)) => push_byte!(decoded),
            Ok(None) => {}
            Err(()) => return false,
          }
        } else {
          push_byte!(c.to_ascii_lowercase());
          i += 1;
        }
      }
      CssState::String(quote) => {
        let c = b[i];
        if c == quote {
          push_byte!(quote);
          state = CssState::Normal;
          i += 1;
        } else if matches!(c, b'\n' | b'\r' | b'\x0C') {
          return false;
        } else if c == b'\\' {
          i += 1;
          if i >= b.len() {
            return false;
          }
          match decode_css_escape(b, &mut i) {
            Ok(Some(decoded)) => push_byte!(decoded),
            Ok(None) => {}
            Err(()) => return false,
          }
        } else {
          push_byte!(c.to_ascii_lowercase());
          i += 1;
        }
      }
    }
  }
  state == CssState::Normal
}

fn decode_css_escape(b: &[u8], i: &mut usize) -> Result<Option<u8>, ()> {
  if b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n') {
    *i += 2;
    return Ok(None);
  }
  if matches!(b[*i], b'\n' | b'\r' | b'\x0C') {
    *i += 1;
    return Ok(None);
  }
  if b[*i].is_ascii_hexdigit() {
    let mut val = 0u32;
    let mut count = 0usize;
    while count < 6 && *i < b.len() && b[*i].is_ascii_hexdigit() {
      let d = match b[*i] {
        c @ b'0'..=b'9' => (c - b'0') as u32,
        c @ b'a'..=b'f' => (c - b'a' + 10) as u32,
        c => (c - b'A' + 10) as u32,
      };
      val = (val << 4) | d;
      *i += 1;
      count += 1;
    }
    if b.get(*i) == Some(&b'\r') && b.get(*i + 1) == Some(&b'\n') {
      *i += 2;
    } else if b.get(*i).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
      *i += 1;
    }
    if val == 0 {
      return Err(());
    }
    Ok(Some(if val < 0x80 { (val as u8).to_ascii_lowercase() } else { 0xFF }))
  } else {
    let out = b[*i].to_ascii_lowercase();
    *i += 1;
    Ok(Some(out))
  }
}

pub(crate) fn allowlisted_charset(charset: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &["iso-8859-1", "us-ascii", "utf-8", "windows-1252"];
  lookup_sorted(charset, ALLOWED)
}

pub(crate) fn allowlisted_http_equiv(directive: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &["content-language", "x-dns-prefetch-control", "x-ua-compatible"];
  lookup_sorted(directive, ALLOWED)
}

pub fn is_blocked_fragment_id(val: &str) -> bool {
  const BLOCKED_DOM_GLOBALS: &[&str] = &[
    "__proto__", "activeelement", "addeventlistener", "array", "atob", "body", "boolean", "caches", "cancelidlecallback", "cleartimeout", "constructor", "cookie", "createelement", "crypto",
    "currentscript", "customelements", "defaultview", "document", "documentelement", "domain", "eval", "fetch", "forms", "frames", "function", "getelementbyid", "hasownproperty", "head", "history",
    "images", "implementation", "indexeddb", "intersectionobserver", "links", "localstorage", "location", "map", "matchmedia", "navigator", "number", "object", "opener", "parent", "promise",
    "prototype", "proxy", "queryselector", "queryselectorall", "readystate", "referrer", "reflect", "requestidlecallback", "screen", "scripts", "self", "sessionstorage", "set", "settimeout",
    "string", "stylesheets", "symbol", "title", "top", "tostring", "url", "valueof", "window",
  ];
  let t = val.trim();
  t.is_empty() || has_ascii_prefix(t, b"cordis-") || has_ascii_prefix(t, b"$cordis") || t.eq_ignore_ascii_case("cordis") || lookup_sorted(t, BLOCKED_DOM_GLOBALS).is_some()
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

macro_rules! preds { ($($v:vis fn $f:ident($a:ident) = $e:expr;)*) => {$( $v fn $f($a: &str) -> bool { $e } )*}; }
preds!(
  fn is_allowed_fragment_attr(n) = is_ascii_lower!(n, b"alt" | b"class" | b"href" | b"id" | b"rel" | b"role" | b"src" | b"srcset" | b"target" | b"title");
  fn is_safe_url_scheme(s) = is_ascii_lower!(s, b"http" | b"https" | b"mailto" | b"tel");
  pub fn is_void_tag(t) = is_ascii_lower!(t, b"area" | b"base" | b"br" | b"col" | b"embed" | b"hr" | b"img" | b"input" | b"link" | b"meta" | b"source" | b"track" | b"wbr");
  pub fn is_raw_text_tag(t) = is_ascii_lower!(t, b"style" | b"script" | b"textarea" | b"title" | b"xmp" | b"noembed" | b"noframes" | b"plaintext");
  pub(crate) fn is_rawtext_or_rcdata_tag(t) = is_ascii_lower!(t, b"textarea" | b"style" | b"script" | b"title" | b"xmp" | b"iframe" | b"noembed" | b"noframes" | b"noscript" | b"plaintext");
  pub fn is_url_attr(n) = is_ascii_lower!(n, b"src" | b"href" | b"cite" | b"data" | b"action" | b"poster" | b"formaction" | b"xlink:href" | b"background");
  pub(crate) fn valid_name(n) = !n.is_empty() && name_len(n) == n.len();
  pub fn is_event_handler_attr(n) = n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on");
  pub fn is_dom_id_attr(n) = n.eq_ignore_ascii_case("id") || n.eq_ignore_ascii_case("name");
  pub fn is_srcdoc_attr(n) = n.eq_ignore_ascii_case("srcdoc");
  pub fn is_srcset_attr(n) = n.eq_ignore_ascii_case("srcset") || n.eq_ignore_ascii_case("imagesrcset");
);

pub(crate) fn sanitize_url_slice(url: &str) -> &str {
  let t = url.trim_start_matches(|c: char| (c as u32) <= 0x20);
  if is_protocol_relative(t) || t.find([':', '/', '?', '#']).is_some_and(|i| t.as_bytes()[i] == b':' && !is_safe_url_scheme(&t[..i])) { "about:blank" } else { t }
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

fn scan_srcset<E>(mut r: &str, mut on_part: impl FnMut(&str, bool) -> Result<(), E>) -> Result<(), E> {
  while !r.is_empty() {
    let (w, rest) = r.split_at(r.find(|c: char| !c.is_ascii_whitespace() && c != ',').unwrap_or(r.len()));
    if !w.is_empty() {
      on_part(w, false)?;
    }
    if rest.is_empty() {
      break;
    }
    let (u, t) = rest.split_at(rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len()));
    let trimmed = u.trim_end_matches(',');
    let cl = sanitize_url_slice(trimmed);
    let changed = cl != trimmed;
    if changed || !cl.is_empty() {
      on_part(cl, changed)?;
    }
    let trailing = &u[trimmed.len()..];
    if !trailing.is_empty() {
      on_part(trailing, false)?;
    }
    let end = if trimmed.len() < u.len() { 0 } else { srcset_descriptor_end(t) };
    if end > 0 {
      on_part(&t[..end], false)?;
    }
    r = &t[end..];
  }
  Ok(())
}

pub fn visit_sanitized_srcset_attr<E>(srcset: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  scan_srcset(srcset, |seg, _| if seg.is_empty() { Ok(()) } else { emit(seg) })
}
