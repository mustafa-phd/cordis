use crate::fragment::HeadElement;
use crate::http::{allowlisted_crossorigin, allowlisted_preload_as, is_protocol_relative, is_same_origin_path, lookup_sorted};
use memchr::{memchr, memchr2};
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
pub(crate) fn allowlisted_fragment_tag(tag: &str) -> Option<&'static str> {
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
    "li" => Some("li"),
    "td" => Some("td"),
    "tr" => Some("tr"),
    _ => lookup_sorted(tag, TAGS),
  }
}
fn clean_meta_key(s: &str) -> Option<&str> {
  (!s.bytes().any(|b| b < 0x20 || b == 0x7F)).then(|| s.trim_matches(' ')).filter(|t| !t.is_empty() && t.len() <= 64 && !t.as_bytes().contains(&b' '))
}
fn has_meta_prefix(t: &str, prefixes: &[&[u8]]) -> bool {
  prefixes.iter().any(|&p| has_ascii_prefix(t, p) && !t[p.len()..].is_empty() && t.as_bytes()[p.len()..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-')))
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
fn url_scheme(s: &str) -> Option<&str> {
  let i = s.as_bytes().iter().position(|&c| matches!(c, b':' | b'/' | b'?' | b'#'))?;
  (s.as_bytes()[i] == b':').then_some(&s[..i])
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
  if is_protocol_relative(t) { Some("about:blank") } else { url_scheme(t).and_then(|s| (!is_safe_url_scheme(s)).then_some("about:blank")) }
}

#[derive(Clone, Copy, Default)]
struct CssTokenMatcher {
  at: bool,
  ident_len: u8,
  wait: u8,
  ident: [u8; 17],
}
impl PartialEq for CssTokenMatcher {
  fn eq(&self, o: &Self) -> bool {
    (self.at, self.ident_len, self.wait) == (o.at, o.ident_len, o.wait)
      && (self.ident_len == 0 || self.ident_len == u8::MAX || self.ident[..self.ident_len as usize] == o.ident[..self.ident_len as usize])
  }
}
impl Eq for CssTokenMatcher {}
fn is_blocked_ident_prefix(at: bool, p: &[u8]) -> bool {
  const BLOCKED: &[(&[u8], bool)] = &[
    (b"url", false),
    (b"data", false),
    (b"vbscript", false),
    (b"behavior", false),
    (b"javascript", false),
    (b"expression", false),
    (b"charset", true),
    (b"image-set", false),
    (b"import", true),
    (b"-moz-binding", false),
    (b"-webkit-image-set", false),
  ];
  BLOCKED.iter().any(|&(w, need_at)| (!need_at || at) && w.starts_with(p))
}
impl CssTokenMatcher {
  fn feed(&mut self, c: u8) -> bool {
    if c == b'@' {
      (self.at, self.ident_len, self.wait) = (true, 0, 0);
      return false;
    }
    if c.is_ascii_alphanumeric() || c == b'-' {
      self.wait = 0;
      let n = self.ident_len as usize;
      if n >= self.ident.len() {
        self.ident_len = u8::MAX;
        return false;
      }
      self.ident[n] = c;
      let len = n + 1;
      self.ident_len = if is_blocked_ident_prefix(self.at, &self.ident[..len]) { len as u8 } else { u8::MAX };
      return self.ident_len != u8::MAX && matches!((len, self.at, &self.ident[..len]), (6, true, b"import") | (7, true, b"charset") | (12, _, b"-moz-binding"));
    }
    self.at = false;
    let hit = if self.wait != 0 {
      if c == self.wait {
        return true;
      }
      if !c.is_ascii_whitespace() {
        self.wait = 0;
      }
      false
    } else if (3..=17).contains(&self.ident_len) {
      let exp = match &self.ident[..self.ident_len as usize] {
        b"url" | b"image-set" | b"expression" | b"-webkit-image-set" => b'(',
        b"data" | b"vbscript" | b"behavior" | b"javascript" => b':',
        _ => 0,
      };
      if exp != 0 && c.is_ascii_whitespace() {
        self.wait = exp;
      }
      exp != 0 && c == exp
    } else {
      false
    };
    self.ident_len = 0;
    hit
  }
}
fn find_css_comment_end(rest: &[u8]) -> Option<usize> {
  let mut pos = 0;
  while let Some(off) = memchr(b'*', &rest[pos..]) {
    let star = pos + off;
    if rest.get(star + 1) == Some(&b'/') {
      return memchr(0, &rest[..star]).is_none().then_some(star);
    }
    pos = star + 1;
  }
  None
}
/// Returns `true` if `css` passes strict CSS validation, rejecting exfiltration/script-execution
/// primitives (`url(`, `image-set(`, `-webkit-image-set(`, `expression(`, `@import`, `@charset`,
/// `-moz-binding`, `behavior:`, `javascript:`, `vbscript:`, `data:`), NUL bytes, unclosed comments,
/// and unclosed or multiline strings (including via CSS backslash escapes or comment splitting).
pub fn is_safe_css(css: &str) -> bool {
  let b = css.as_bytes();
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
      if prev != spaced && prev.ident_len != u8::MAX && !stripped[..stripped_len].contains(&prev) {
        if stripped_len == stripped.len() {
          return false;
        }
        stripped[stripped_len] = prev;
        stripped_len += 1;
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
      if (m.at || m.ident_len != 0 || m.wait != 0) && m.ident_len != u8::MAX && m != spaced && !stripped[..w].contains(&m) {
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
    let disallowed = val == 0 || (val < 0x20 && !matches!(val, 0x09 | 0x0A | 0x0C | 0x0D)) || val == 0x7F;
    return (!disallowed).then(|| Some(if val < 0x80 { (val as u8).to_ascii_lowercase() } else { 0xFF })).ok_or(());
  }
  let out = b[*i].to_ascii_lowercase();
  *i += 1;
  Ok(Some(out))
}
pub(crate) fn visit_safe_head_element<T>(el: &HeadElement, out: &mut T, on_void: impl FnOnce(&mut T, &'static str, &[(&'static str, &str)]), on_style: impl FnOnce(&mut T, &str)) {
  const LINK_RELS: &[&str] = &["alternate", "author", "canonical", "dns-prefetch", "help", "icon", "license", "next", "nofollow", "noopener", "noreferrer", "preconnect", "prev"];
  const CHARSETS: &[&str] = &["iso-8859-1", "us-ascii", "utf-8", "windows-1252"];
  const HTTP_EQUIVS: &[&str] = &["content-language", "x-dns-prefetch-control", "x-ua-compatible"];
  match el {
    HeadElement::Meta { name, content } => allowlisted_meta_name(name).map_or((), |n| on_void(out, "meta", &[("name", n), ("content", content)])),
    HeadElement::PropertyMeta { property, content } => allowlisted_meta_property(property).map_or((), |p| on_void(out, "meta", &[("property", p), ("content", content)])),
    HeadElement::Charset(cs) => lookup_sorted(cs.trim(), CHARSETS).map_or((), |c| on_void(out, "meta", &[("charset", c)])),
    HeadElement::HttpEquiv { http_equiv, content } => lookup_sorted(http_equiv.trim(), HTTP_EQUIVS).map_or((), |c| on_void(out, "meta", &[("http-equiv", c), ("content", content)])),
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
        Some(co) => match allowlisted_crossorigin(co.trim()) {
          Some(c) => {
            attrs[3].1 = c;
            4
          }
          None => return,
        },
        None => 3,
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
  (3..=20).contains(&b.len()) && b.iter().all(|&c| c.is_ascii_alphabetic() || c == b'_') && lookup_sorted(t, BLOCKED_DOM_GLOBALS).is_some()
}
pub fn is_reserved_cordis_attr(n: &str) -> bool {
  has_ascii_prefix(n, b"data-cordis")
}
pub(crate) fn allowlisted_fragment_attr_key(k: &str, v: &str) -> Option<Option<&'static str>> {
  const ATTRS: &[&str] = &["alt", "class", "href", "rel", "role", "src", "srcset", "target", "title"];
  match k {
    "class" => return Some(Some("class")),
    "href" => return Some(Some("href")),
    "id" => return (!is_blocked_fragment_id(v)).then_some(Some("id")),
    "src" => return Some(Some("src")),
    "alt" => return Some(Some("alt")),
    "title" => return Some(Some("title")),
    _ if k.eq_ignore_ascii_case("id") => return (!is_blocked_fragment_id(v)).then_some(Some("id")),
    _ => {}
  }
  lookup_sorted(k, ATTRS).map(Some).or_else(|| ((has_ascii_prefix(k, b"data-") || has_ascii_prefix(k, b"aria-")) && !is_reserved_cordis_attr(k) && valid_name(k)).then_some(None))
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
  if (!valid_name(n) && !valid_attr_name_non_ascii(n)) || (b.len() > 2 && b0 == b'o' && (b[1] | 0x20) == b'n') || (b.len() >= 11 && b0 == b'd' && b[..11].eq_ignore_ascii_case(b"data-cordis")) {
    return AttrKind::Blocked;
  }
  AttrKind::Normal
}
#[derive(Clone, Copy)]
pub(crate) struct TagFlags(u16);
macro_rules! tag_flag_bits {
  ($($c:ident = $bit:expr => $f:ident;)*) => {
    impl TagFlags {
      $(const $c: u16 = 1 << $bit;)*
      $(#[inline] pub(crate) fn $f(self) -> bool { (self.0 & Self::$c) != 0 })*
      #[inline] pub(crate) fn classify(tag: &str) -> Self { classify_tag(tag) }
      pub(crate) const VALID_ONLY: Self = Self(Self::VALID);
    }
  };
}
tag_flag_bits!(
  VALID = 0 => is_valid; VOID = 1 => is_void; RAWTEXT_OR_RCDATA = 2 => is_rawtext_or_rcdata;
  SPECIAL_TMPL = 3 => is_special_tmpl; HEAD = 4 => is_head; PLAINTEXT = 5 => is_plaintext;
  HTML = 6 => is_html; BODY = 7 => is_body; SCRIPT_OR_STYLE = 8 => is_script_or_style;
  TEMPLATE = 9 => is_template;
);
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
    (8, b't' | b'n') if b.eq_ignore_ascii_case(b"textarea") || b.eq_ignore_ascii_case(b"noframes") || b.eq_ignore_ascii_case(b"noscript") => return TagFlags(TagFlags::VALID | RAW_TMPL),
    (9, b'p') if b.eq_ignore_ascii_case(b"plaintext") => return TagFlags(TagFlags::VALID | RAW_TMPL | TagFlags::PLAINTEXT),
    _ => {}
  }
  if valid_name(tag) { TagFlags::VALID_ONLY } else { TagFlags(0) }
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
#[inline]
pub fn sanitize_style_attr(css: &str) -> Option<&str> {
  (memchr(b'<', css.as_bytes()).is_none() && is_safe_css(css)).then_some(css)
}
#[inline]
pub fn visit_sanitized_style_attr<E>(css: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  if let Some(s) = sanitize_style_attr(css).filter(|s| !s.is_empty()) {
    emit(s)?;
  }
  Ok(())
}
#[inline(always)]
fn sanitize_trimmed_url(t: &str) -> &str {
  if t.starts_with("https://") || t.starts_with("http://") {
    return t;
  }
  if is_protocol_relative(t) || url_scheme(t).is_some_and(|s| !is_safe_url_scheme(s)) { "about:blank" } else { t }
}
#[inline]
pub fn sanitize_url_slice(url: &str) -> &str {
  let b = url.as_bytes();
  let mut start = 0usize;
  while start < b.len() && b[start] <= 0x20 {
    start += 1;
  }
  sanitize_trimmed_url(&url[start..])
}
pub(crate) fn sanitize_island_module_url(url: &str) -> Option<&str> {
  let s = sanitize_url_slice(url);
  (!s.is_empty() && s != "about:blank" && !url_scheme(s).is_some_and(|sc| !sc.eq_ignore_ascii_case("http") && !sc.eq_ignore_ascii_case("https"))).then_some(s)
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
  rem.iter().position(u8::is_ascii_whitespace).map_or(b.len(), |j| i + j)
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
      i = loop {
        let Some(rel) = memchr2(b',', b'(', &b[i..]) else { break b.len() };
        i += rel;
        if b[i] == b',' {
          break i + 1;
        }
        let Some(close) = memchr(b')', &b[i + 1..]) else { break b.len() };
        i += close + 2;
      };
    }
  }
  if clean_start < b.len() {
    emit(&src[clean_start..])?;
  }
  Ok(())
}
