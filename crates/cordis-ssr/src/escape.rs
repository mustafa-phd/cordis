//! SIMD-accelerated HTML escaping, URL sanitization, and fragment sanitization.

use memchr::{memchr, memchr2, memchr3};
use std::borrow::Cow;

fn lower_ascii<'a>(s: &str, buf: &'a mut [u8; 16]) -> Option<&'a [u8]> {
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

fn has_ascii_prefix(s: &str, prefix: &[u8]) -> bool {
  s.as_bytes().get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}
fn push_ascii_lowercase(s: &str, out: &mut String) {
  if !s.bytes().any(|b| b.is_ascii_uppercase()) {
    return out.push_str(s);
  }
  out.reserve(s.len());
  out.extend(s.chars().map(|c| c.to_ascii_lowercase()));
}
fn name_len(s: &str) -> usize {
  s.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')).count()
}
fn is_tag_boundary(s: &str, n: usize, allow_gt: bool) -> bool {
  s.as_bytes().get(n).is_none_or(|&c| c.is_ascii_whitespace() || c == b'/' || (allow_gt && c == b'>'))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TagKind {
  RawDrop,
  NestedDrop,
  Allowed,
  AllowedVoid,
  Other,
}

fn classify_tag(tag: &str) -> TagKind {
  let mut buf = [0; 16];
  let Some(low) = lower_ascii(tag, &mut buf) else {
    return TagKind::Other;
  };
  match low {
    b"iframe" | b"noembed" | b"noframes" | b"noscript" | b"plaintext" | b"script" | b"style" | b"textarea" | b"title" | b"xmp" => TagKind::RawDrop,
    b"applet" | b"math" | b"object" | b"svg" | b"template" => TagKind::NestedDrop,
    b"br" | b"col" | b"hr" | b"img" | b"wbr" => TagKind::AllowedVoid,
    b"a" | b"abbr" | b"address" | b"article" | b"aside" | b"b" | b"bdi" | b"bdo" | b"blockquote" | b"caption" | b"cite" | b"code" | b"colgroup" | b"data" | b"dd" | b"del" | b"details" | b"dfn"
    | b"div" | b"dl" | b"dt" | b"em" | b"figcaption" | b"figure" | b"footer" | b"h1" | b"h2" | b"h3" | b"h4" | b"h5" | b"h6" | b"header" | b"hgroup" | b"i" | b"ins" | b"kbd" | b"li" | b"main"
    | b"mark" | b"nav" | b"ol" | b"p" | b"picture" | b"pre" | b"q" | b"rp" | b"rt" | b"ruby" | b"s" | b"samp" | b"search" | b"section" | b"small" | b"span" | b"strong" | b"sub" | b"summary"
    | b"sup" | b"table" | b"tbody" | b"td" | b"tfoot" | b"th" | b"thead" | b"time" | b"tr" | b"u" | b"ul" | b"var" => TagKind::Allowed,
    _ => TagKind::Other,
  }
}

macro_rules! preds { ($($v:vis fn $f:ident($a:ident) = $e:expr;)*) => {$( $v fn $f($a: &str) -> bool { $e } )*}; }
preds!(
  fn is_allowed_attr(n) = is_ascii_lower!(n, b"alt" | b"class" | b"href" | b"id" | b"rel" | b"role" | b"src" | b"srcset" | b"target" | b"title");
  fn is_safe_url_scheme(s) = is_ascii_lower!(s, b"http" | b"https" | b"mailto" | b"tel");
  pub fn is_void_tag(t) = is_ascii_lower!(t, b"area" | b"base" | b"br" | b"col" | b"embed" | b"hr" | b"img" | b"input" | b"link" | b"meta" | b"source" | b"track" | b"wbr");
  pub fn is_url_attr(n) = is_ascii_lower!(n, b"src" | b"href" | b"cite" | b"data" | b"action" | b"poster" | b"formaction" | b"xlink:href");
  pub(crate) fn valid_name(n) = !n.is_empty() && name_len(n) == n.len();
  pub fn is_event_handler_attr(n) = n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on");
  pub fn is_srcdoc_attr(n) = n.eq_ignore_ascii_case("srcdoc");
  pub fn is_srcset_attr(n) = n.eq_ignore_ascii_case("srcset");
  fn is_font_breakout_attr(n) = is_ascii_lower!(n, b"color" | b"face" | b"size");
  fn is_annotation_xml_html_encoding(v) = v.eq_ignore_ascii_case("text/html") || v.eq_ignore_ascii_case("application/xhtml+xml");
);

fn is_foreign_breakout_tag_name(tag: &str) -> bool {
  const TAGS: &[&[u8]] = &[
    b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
    b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
  ];
  lower_ascii(tag, &mut [0; 16]).is_some_and(|low| TAGS.binary_search(&low).is_ok())
}

type FindFn = fn(&str, usize) -> Option<usize>;
type EmitFn = fn(&str, usize, &mut String) -> usize;
fn write_rep(s: &str, mut p: usize, o: &mut String, find: FindFn, emit: EmitFn) {
  let mut last = 0;
  loop {
    o.push_str(&s[last..p]);
    last = p + emit(s, p, o);
    let Some(n) = find(s, last) else { break };
    p = n;
  }
  o.push_str(&s[last..]);
}
fn esc_byte(s: &str, p: usize, o: &mut String) -> usize {
  o.push_str(match s.as_bytes()[p] {
    b'&' => "&amp;",
    b'<' => "&lt;",
    b'>' => "&gt;",
    b'"' => "&quot;",
    _ => "&#39;",
  });
  1
}
macro_rules! def_esc {
    ($($cow:ident, $write:ident, $find:expr, $emit:expr);* $(;)?) => {$(
        pub fn $write(s: &str, o: &mut String) { if let Some(f) = ($find)(s, 0) { write_rep(s, f, o, $find, $emit); } else { o.push_str(s); } }
        pub fn $cow(s: &str) -> Cow<'_, str> { ($find)(s, 0).map_or(Cow::Borrowed(s), |f| { let mut o = String::with_capacity(s.len() + 8); write_rep(s, f, &mut o, $find, $emit); Cow::Owned(o) }) }
    )*};
}
def_esc!(
    escape_text, write_escaped_text, |s: &str, i: usize| memchr3(b'&', b'<', b'>', &s.as_bytes()[i..]).map(|r| i + r), esc_byte;
    escape_attr, write_escaped_attr, |s: &str, i: usize| { let sl = &s.as_bytes()[i..]; let a = memchr3(b'&', b'<', b'>', sl); memchr2(b'"', b'\'', &sl[..a.unwrap_or(sl.len())]).or(a).map(|r| i + r) }, esc_byte;
    escape_style, write_escaped_style, |s: &str, mut i: usize| { let b = s.as_bytes(); while let Some(r) = memchr(b'<', &b[i..]) { if b.get(i + r + 1) == Some(&b'/') { return Some(i + r); } i += r + 1; } None }, |_, _, o| { o.push_str("<\\/"); 2 };
    escape_script_json, write_escaped_script_json, |s: &str, i: usize| s[i..].find(['<', '>', '&', '\u{2028}', '\u{2029}']).map(|r| i + r), |s: &str, p: usize, o: &mut String| { let c = s[p..].chars().next().expect("valid"); o.push_str(match c { '<' => r"\u003c", '>' => r"\u003e", '&' => r"\u0026", '\u{2028}' => r"\u2028", _ => r"\u2029" }); c.len_utf8() };
);

fn hash_tag_ascii_lower(tag: &str) -> u64 {
  tag.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(0x0100_0000_01b3))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Integration {
  None,
  Html,
  MathText,
}

const MAX_HTML_IN_FOREIGN: usize = 64;

#[derive(Clone, Copy)]
enum ScanScope {
  Template,
  Foreign { svg: bool, integration: Integration, tag_hash: u64, html_overflow: bool },
  HtmlInForeign(u64),
}

#[derive(Default)]
pub(crate) struct TemplateScanState {
  stack: Vec<ScanScope>,
  template_depth: usize,
}

impl TemplateScanState {
  fn in_foreign_for_start_tag(&self, tag: &str) -> bool {
    match self.stack.last() {
      Some(ScanScope::Foreign { html_overflow: false, integration: Integration::None, .. }) => true,
      Some(ScanScope::Foreign { html_overflow: false, integration: Integration::MathText, .. }) => tag.eq_ignore_ascii_case("mglyph") || tag.eq_ignore_ascii_case("malignmark"),
      _ => false,
    }
  }
  fn in_foreign_html_depth(&self) -> Option<usize> {
    let mut count = 0;
    for scope in self.stack.iter().rev() {
      match scope {
        ScanScope::HtmlInForeign(_) => count += 1,
        ScanScope::Foreign { .. } => return Some(count),
        ScanScope::Template => return None,
      }
    }
    None
  }
  fn pop_foreign_until_html_or_integration(&mut self) {
    while matches!(self.stack.last(), Some(ScanScope::Foreign { integration: Integration::None, .. })) {
      self.stack.pop();
    }
  }
  fn foreign_integration(svg: bool, tag: &str, html_encoding: bool) -> Integration {
    lower_ascii(tag, &mut [0; 16]).map_or(Integration::None, |low| match (svg, low) {
      (true, b"foreignobject" | b"desc" | b"title") => Integration::Html,
      (false, b"mi" | b"mo" | b"mn" | b"ms" | b"mtext") => Integration::MathText,
      (false, b"annotation-xml") if html_encoding => Integration::Html,
      _ => Integration::None,
    })
  }
  fn on_start_tag(&mut self, tag: &str, self_closing: bool, font_breakout: bool, html_encoding: bool, raw_text_self_contained: bool) -> bool {
    if self.in_foreign_for_start_tag(tag) {
      if is_foreign_breakout_tag_name(tag) || (tag.eq_ignore_ascii_case("font") && font_breakout) {
        self.pop_foreign_until_html_or_integration();
      } else {
        if !self_closing && let Some(&ScanScope::Foreign { svg, .. }) = self.stack.last() {
          self.stack.push(ScanScope::Foreign { svg, integration: Self::foreign_integration(svg, tag, html_encoding), tag_hash: hash_tag_ascii_lower(tag), html_overflow: false });
        }
        return false;
      }
    }
    if tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math") {
      if !self_closing {
        self.stack.push(ScanScope::Foreign { svg: tag.len() == 3, integration: Integration::None, tag_hash: hash_tag_ascii_lower(tag), html_overflow: false });
      }
      return false;
    }
    if tag.eq_ignore_ascii_case("template") {
      self.stack.push(ScanScope::Template);
      self.template_depth += 1;
      return false;
    }
    if !raw_text_self_contained
      && !is_void_tag(tag)
      && let Some(depth) = self.in_foreign_html_depth()
    {
      if depth < MAX_HTML_IN_FOREIGN {
        self.stack.push(ScanScope::HtmlInForeign(hash_tag_ascii_lower(tag)));
      } else {
        let foreign_idx = self.stack.len() - 1 - depth;
        if let ScanScope::Foreign { html_overflow, .. } = &mut self.stack[foreign_idx] {
          *html_overflow = true;
        }
      }
    }
    true
  }
  fn on_start_tag_raw(&mut self, tag: &str, attrs: &str, self_closing: bool) -> bool {
    let (mut font_breakout, mut html_encoding) = (false, false);
    if tag.eq_ignore_ascii_case("font") || tag.eq_ignore_ascii_case("annotation-xml") {
      let mut s = attrs;
      while let Some((name, val, rest)) = scan_html_attr(s) {
        s = rest;
        font_breakout |= is_font_breakout_attr(name);
        html_encoding |= name.eq_ignore_ascii_case("encoding") && val.is_some_and(is_annotation_xml_html_encoding);
      }
    }
    self.on_start_tag(tag, self_closing, font_breakout, html_encoding, classify_tag(tag) == TagKind::RawDrop)
  }
  pub(crate) fn on_element_open(&mut self, tag: &str, attrs: &[(&str, Cow<'static, str>)]) {
    let font_breakout = tag.eq_ignore_ascii_case("font") && attrs.iter().any(|(k, _)| is_font_breakout_attr(k));
    let html_encoding = tag.eq_ignore_ascii_case("annotation-xml") && attrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("encoding") && is_annotation_xml_html_encoding(v));
    self.on_start_tag(tag, false, font_breakout, html_encoding, false);
  }
  fn on_template_close(&mut self) -> bool {
    let ok = self.template_depth > 0 && matches!(self.stack.last(), Some(ScanScope::Template));
    if ok {
      self.stack.pop();
      self.template_depth -= 1;
    }
    ok
  }
  fn on_end_tag(&mut self, tag: &str) {
    match self.stack.last() {
      None | Some(ScanScope::Template | ScanScope::Foreign { html_overflow: true, .. }) => {}
      Some(ScanScope::HtmlInForeign(_)) => {
        let target = hash_tag_ascii_lower(tag);
        for idx in (0..self.stack.len()).rev() {
          match self.stack[idx] {
            ScanScope::HtmlInForeign(h) if h == target => return self.stack.truncate(idx),
            ScanScope::HtmlInForeign(_) => {}
            ScanScope::Foreign { .. } | ScanScope::Template => break,
          }
        }
      }
      Some(ScanScope::Foreign { integration, .. }) => {
        if *integration == Integration::None && (tag.eq_ignore_ascii_case("br") || tag.eq_ignore_ascii_case("p")) {
          return self.pop_foreign_until_html_or_integration();
        }
        let (target, len) = (hash_tag_ascii_lower(tag), self.stack.len());
        let start = len.saturating_sub(64);
        let mut hit_cap = start > 0;
        for idx in (start..len).rev() {
          match self.stack[idx] {
            ScanScope::Template | ScanScope::HtmlInForeign(_) => {
              hit_cap = false;
              break;
            }
            ScanScope::Foreign { tag_hash, .. } if tag_hash == target => return self.stack.truncate(idx),
            ScanScope::Foreign { .. } => {}
          }
        }
        if hit_cap && matches!(self.stack.last(), Some(ScanScope::Foreign { integration, .. }) if *integration != Integration::None) {
          self.stack.pop();
        }
      }
    }
  }
  pub(crate) fn on_element_close(&mut self, tag: &str) -> bool {
    if tag.eq_ignore_ascii_case("template") {
      self.on_template_close()
    } else {
      self.on_end_tag(tag);
      true
    }
  }
  pub(crate) fn close_unclosed_templates(&self, out: &mut String) {
    (0..self.template_depth).for_each(|_| out.push_str("</template>"));
  }
}

fn is_template_close_at(rest: &str) -> bool {
  rest.strip_prefix("</").is_some_and(|a| has_ascii_prefix(a, b"template") && is_tag_boundary(a, 8, true))
}
fn escape_template_closes_in(s: &str, mut i: usize, emit: &mut impl FnMut(usize)) {
  while let Some(rel) = memchr(b'<', &s.as_bytes()[i..]) {
    let pos = i + rel;
    if is_template_close_at(&s[pos..]) {
      emit(pos);
      i = pos + 10;
    } else {
      i = pos + 1;
    }
  }
}

fn scan_template_escapes(s: &str, state: &mut TemplateScanState, mut emit_escape: impl FnMut(usize)) {
  let (b, mut i) = (s.as_bytes(), 0);
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let (pos, rest, after_lt) = (i + rel, &s[i + rel..], &s[i + rel + 1..]);
    if after_lt.starts_with(['!', '?']) {
      let allow_cdata = matches!(state.stack.last(), Some(ScanScope::Foreign { html_overflow: false, .. }));
      let (end, fail_off) = scan_markup_decl_inner(rest, allow_cdata);
      let Some(len) = end else { return escape_template_closes_in(s, pos + fail_off, &mut emit_escape) };
      i = pos + len;
    } else if let Some(after_slash) = after_lt.strip_prefix('/') {
      if is_template_close_at(rest) {
        if !state.on_template_close() {
          emit_escape(pos);
        }
        i = pos + 10;
      } else {
        let n = name_len(after_slash);
        if n > 0 && is_tag_boundary(after_slash, n, true) {
          state.on_end_tag(&after_slash[..n]);
        }
        i = pos + 2 + n;
      }
    } else if after_lt.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
      let Some((header, tail, self_closing)) = scan_tag_open(after_lt) else {
        return escape_template_closes_in(s, pos + 1, &mut emit_escape);
      };
      let (next_i, n) = (s.len() - tail.len(), name_len(header));
      let tag = &header[..n];
      i = next_i;
      if is_tag_boundary(header, n, false) && state.on_start_tag_raw(tag, &header[n..], self_closing) {
        if tag.eq_ignore_ascii_case("plaintext") {
          return escape_template_closes_in(s, next_i, &mut emit_escape);
        } else if tag.eq_ignore_ascii_case("noscript") {
          i = find_raw_tag_close(&s[next_i..], tag).map_or(s.len(), |(_, e)| next_i + e);
          escape_template_closes_in(&s[..i], next_i, &mut emit_escape);
        } else if tag.eq_ignore_ascii_case("script") {
          let Some((_, end)) = find_script_tag_close(&s[next_i..]) else {
            return escape_template_closes_in(s, next_i, &mut emit_escape);
          };
          i = next_i + end;
        } else if classify_tag(tag) == TagKind::RawDrop {
          let Some((_, end)) = find_raw_tag_close(&s[next_i..], tag) else {
            return escape_template_closes_in(s, next_i, &mut emit_escape);
          };
          i = next_i + end;
        }
      }
    } else {
      i = pos + 1;
    }
  }
}
pub(crate) fn write_escaped_template_with_state(s: &str, out: &mut String, state: &mut TemplateScanState) {
  if memchr(b'<', s.as_bytes()).is_none() {
    return out.push_str(s);
  }
  let mut last = 0;
  scan_template_escapes(s, state, |pos| {
    out.extend([&s[last..pos], "&lt;"]);
    last = pos + 1;
  });
  out.push_str(&s[last..]);
}
pub fn write_escaped_template(s: &str, o: &mut String) {
  write_escaped_template_with_state(s, o, &mut TemplateScanState::default());
}
pub fn escape_template(s: &str) -> Cow<'_, str> {
  if memchr(b'<', s.as_bytes()).is_none() {
    return Cow::Borrowed(s);
  }
  let (mut state, mut out, mut last) = (TemplateScanState::default(), None::<String>, 0);
  scan_template_escapes(s, &mut state, |pos| {
    let buf = out.get_or_insert_with(|| String::with_capacity(s.len() + 8));
    buf.extend([&s[last..pos], "&lt;"]);
    last = pos + 1;
  });
  out.map_or(Cow::Borrowed(s), |mut buf| {
    buf.push_str(&s[last..]);
    Cow::Owned(buf)
  })
}

fn is_protocol_relative(t: &str) -> bool {
  let mut b = t.bytes().filter(|c| !matches!(c, b'\t' | b'\n' | b'\r'));
  matches!((b.next(), b.next()), (Some(b'/' | b'\\'), Some(b'/' | b'\\')))
}
pub fn sanitize_url_attr(url: &str) -> Cow<'_, str> {
  let t = url.trim_start_matches(|c: char| (c as u32) <= 0x20);
  let bad = |i| t.as_bytes()[i] == b':' && !is_safe_url_scheme(&t[..i]);
  Cow::Borrowed(if is_protocol_relative(t) || t.find([':', '/', '?', '#']).is_some_and(bad) { "about:blank" } else { t })
}
fn srcset_descriptor_end(t: &str) -> usize {
  let (b, mut i) = (t.as_bytes(), 0);
  while let Some(rel) = memchr2(b',', b'(', &b[i..]) {
    i += rel;
    if b[i] == b',' {
      return i + 1;
    }
    let Some(close) = memchr(b')', &b[i + 1..]) else {
      return b.len();
    };
    i += close + 2;
  }
  b.len()
}
pub fn sanitize_srcset_attr(srcset: &str) -> Cow<'_, str> {
  let (mut out, mut r, mut chg) = (String::new(), srcset, false);
  while !r.is_empty() {
    let (w, rest) = r.split_at(r.find(|c: char| !c.is_ascii_whitespace() && c != ',').unwrap_or(r.len()));
    out.push_str(w);
    if rest.is_empty() {
      break;
    }
    let (u, t) = rest.split_at(rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len()));
    let trimmed = u.trim_end_matches(',');
    let cl = sanitize_url_attr(trimmed);
    chg |= cl.as_ref() != trimmed;
    out.extend([cl.as_ref(), &u[trimmed.len()..]]);
    let end = if trimmed.len() < u.len() { 0 } else { srcset_descriptor_end(t) };
    out.push_str(&t[..end]);
    r = &t[end..];
  }
  if chg { Cow::Owned(out) } else { Cow::Borrowed(srcset) }
}
pub(crate) fn clean_attr<'a>(n: &str, v: &'a str) -> Cow<'a, str> {
  if is_url_attr(n) {
    sanitize_url_attr(v)
  } else if is_srcset_attr(n) {
    sanitize_srcset_attr(v)
  } else {
    Cow::Borrowed(v)
  }
}

fn decode_entities(s: &str) -> Cow<'_, str> {
  const E: [(&str, char); 5] = [("lt", '<'), ("gt", '>'), ("amp", '&'), ("quot", '"'), ("apos", '\'')];
  if memchr(b'&', s.as_bytes()).is_none() {
    return Cow::Borrowed(s);
  }
  let (mut out, mut r) = (String::with_capacity(s.len()), s);
  while let Some(i) = memchr(b'&', r.as_bytes()) {
    out.push_str(&r[..i]);
    r = &r[i + 1..];
    if let Some(n) = r.strip_prefix('#') {
      let (rad, d) = n.strip_prefix(['x', 'X']).map_or((10, n), |h| (16, h));
      let k = d.bytes().take_while(|b| b.is_ascii_digit() || (rad == 16 && b.is_ascii_hexdigit())).count();
      if k > 0 {
        out.push(u32::from_str_radix(&d[..k], rad).ok().filter(|&v| v > 0).and_then(char::from_u32).unwrap_or('\u{FFFD}'));
        r = d[k..].strip_prefix(';').unwrap_or(&d[k..]);
        continue;
      }
    } else if let Some(e) = memchr(b';', &r.as_bytes()[..r.len().min(6)])
      && let Some(c) = E.iter().find_map(|&(k, v)| r[..e].eq_ignore_ascii_case(k).then_some(v))
    {
      out.push(c);
      r = &r[e + 1..];
      continue;
    }
    out.push('&');
  }
  out.push_str(r);
  Cow::Owned(out)
}

#[derive(Clone, Copy)]
enum TagState {
  TagName,
  BeforeAttrName,
  AttrName,
  AfterAttrName,
  BeforeAttrVal,
  UnquotedAttrVal,
}

/// Scans an HTML start-tag header starting immediately after `<`.
/// Returns `(header_before_close, rest_after_gt, self_closing)` while skipping quoted attribute values.
pub fn scan_tag_open(s: &str) -> Option<(&str, &str, bool)> {
  let (b, mut p, mut state) = (s.as_bytes(), 0, TagState::TagName);
  while p < b.len() {
    match (state, b[p]) {
      (_, b'>') => return Some((&s[..p], &s[p + 1..], false)),
      (TagState::TagName | TagState::BeforeAttrName | TagState::AttrName | TagState::AfterAttrName, b'/') if b.get(p + 1) == Some(&b'>') => {
        return Some((&s[..p], &s[p + 2..], true));
      }
      (TagState::TagName | TagState::BeforeAttrName | TagState::AttrName | TagState::AfterAttrName, b'/') => {
        state = TagState::BeforeAttrName;
        p += 1;
      }
      (TagState::TagName | TagState::UnquotedAttrVal, c) if c.is_ascii_whitespace() => {
        state = TagState::BeforeAttrName;
        p += 1;
      }
      (TagState::BeforeAttrName | TagState::AfterAttrName | TagState::BeforeAttrVal, c) if c.is_ascii_whitespace() => p += 1,
      (TagState::AttrName, c) if c.is_ascii_whitespace() => {
        state = TagState::AfterAttrName;
        p += 1;
      }
      (TagState::AttrName | TagState::AfterAttrName, b'=') => {
        state = TagState::BeforeAttrVal;
        p += 1;
      }
      (TagState::BeforeAttrName | TagState::AfterAttrName, _) => {
        state = TagState::AttrName;
        p += 1;
      }
      (TagState::BeforeAttrVal, b'"' | b'\'') => {
        p += memchr(b[p], &b[p + 1..])? + 2;
        state = TagState::BeforeAttrName;
      }
      (TagState::BeforeAttrVal, _) => {
        state = TagState::UnquotedAttrVal;
        p += 1;
      }
      (TagState::TagName | TagState::AttrName | TagState::UnquotedAttrVal, _) => p += 1,
    }
  }
  None
}

/// Scans an HTML comment starting at `<!--`, returning its byte length including `-->`, `--!>`,
/// or abruptly-closed `<!-->` / `<!--->` per HTML5.
pub fn scan_html_comment(src: &str) -> Option<usize> {
  let c = src.strip_prefix("<!--")?;
  if c.starts_with('>') {
    return Some(5);
  }
  if c.starts_with("->") {
    return Some(6);
  }
  let (b, mut i) = (c.as_bytes(), 0);
  while let Some(rel) = memchr(b'>', &b[i..]) {
    let gt = i + rel;
    if b[..gt].ends_with(b"--") || b[..gt].ends_with(b"--!") {
      return Some(4 + gt + 1);
    }
    i = gt + 1;
  }
  None
}

fn scan_markup_decl_inner(src: &str, allow_cdata: bool) -> (Option<usize>, usize) {
  let Some(r) = src.strip_prefix('<') else {
    return (None, 0);
  };
  if r.starts_with("!--") {
    (scan_html_comment(src), 4)
  } else if allow_cdata && r.starts_with("![CDATA[") {
    (r[8..].find("]]>").map(|i| 12 + i), 9)
  } else if r.starts_with(['!', '?']) {
    (memchr(b'>', r.as_bytes()).map(|i| i + 2), 2)
  } else {
    (None, 0)
  }
}

/// Scans an HTML markup declaration (`<!...>` or `<?...>`, including comments and CDATA) starting at `<`.
/// Returns its byte length if properly terminated, or `None` if unclosed.
pub fn scan_markup_decl(src: &str) -> Option<usize> {
  scan_markup_decl_inner(src, true).0
}

enum CloseTagScan {
  Matched(usize),
  NoMatch,
  NoGt,
}

fn scan_close_tag_inner(src: &str, tag: &str) -> CloseTagScan {
  let Some(rest) = src.strip_prefix("</") else {
    return CloseTagScan::NoMatch;
  };
  if !has_ascii_prefix(rest, tag.as_bytes()) {
    return CloseTagScan::NoMatch;
  }
  let prefix = 2 + tag.len();
  let after_name = &rest[tag.len()..];
  match after_name.as_bytes().first() {
    Some(b'>') => CloseTagScan::Matched(prefix + 1),
    Some(b) if b.is_ascii_whitespace() || *b == b'/' => memchr(b'>', after_name.as_bytes()).map_or(CloseTagScan::NoGt, |gt| CloseTagScan::Matched(prefix + gt + 1)),
    _ => CloseTagScan::NoMatch,
  }
}

/// Matches a closing tag `</tag([ \t\r\n\f/][^>]*)?>` at the start of `src` (ASCII case-insensitive),
/// returning its byte length.
pub fn scan_close_tag(src: &str, tag: &str) -> Option<usize> {
  match scan_close_tag_inner(src, tag) {
    CloseTagScan::Matched(len) => Some(len),
    CloseTagScan::NoMatch | CloseTagScan::NoGt => None,
  }
}

/// Finds the first `</tag([ \t\r\n\f/][^>]*)?>` closing tag in `src`, returning `(start_offset, end_offset)`.
pub fn find_raw_tag_close(src: &str, tag: &str) -> Option<(usize, usize)> {
  let (b, mut i) = (src.as_bytes(), 0);
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let pos = i + rel;
    match scan_close_tag_inner(&src[pos..], tag) {
      CloseTagScan::Matched(len) => return Some((pos, pos + len)),
      CloseTagScan::NoGt => return None,
      CloseTagScan::NoMatch => i = pos + 1,
    }
  }
  None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptState {
  Data,
  Escaped,
  DoubleEscaped,
}

fn is_script_boundary(b: &[u8], idx: usize) -> bool {
  b.get(idx).is_some_and(|&c| c.is_ascii_whitespace() || c == b'/' || c == b'>')
}

fn find_script_tag_close(src: &str) -> Option<(usize, usize)> {
  let (b, mut i, mut state, mut esc_start) = (src.as_bytes(), 0, ScriptState::Data, 0);
  while i < b.len() {
    let rel = if state == ScriptState::Data { memchr(b'<', &b[i..]) } else { memchr2(b'<', b'>', &b[i..]) }?;
    let pos = i + rel;
    match state {
      ScriptState::Data => {
        if src[pos..].starts_with("<!--") {
          let after = &src[pos + 4..];
          if after.starts_with('>') {
            i = pos + 5;
          } else if after.starts_with("->") {
            i = pos + 6;
          } else {
            state = ScriptState::Escaped;
            esc_start = pos + 4;
            i = pos + 4;
          }
        } else {
          match scan_close_tag_inner(&src[pos..], "script") {
            CloseTagScan::Matched(len) => return Some((pos, pos + len)),
            CloseTagScan::NoGt => return None,
            CloseTagScan::NoMatch => i = pos + 1,
          }
        }
      }
      ScriptState::Escaped if b[pos] == b'>' => {
        if pos >= esc_start + 2 && b[..pos].ends_with(b"--") {
          state = ScriptState::Data;
        }
        i = pos + 1;
      }
      ScriptState::Escaped => match scan_close_tag_inner(&src[pos..], "script") {
        CloseTagScan::Matched(len) => return Some((pos, pos + len)),
        CloseTagScan::NoGt => return None,
        CloseTagScan::NoMatch => {
          if has_ascii_prefix(&src[pos + 1..], b"script") && is_script_boundary(b, pos + 7) {
            state = ScriptState::DoubleEscaped;
            esc_start = pos + 8;
            i = pos + 8;
          } else {
            i = pos + 1;
          }
        }
      },
      ScriptState::DoubleEscaped if b[pos] == b'>' => {
        if pos >= esc_start + 2 && b[..pos].ends_with(b"--") {
          state = ScriptState::Data;
        }
        i = pos + 1;
      }
      ScriptState::DoubleEscaped => {
        if src[pos..].strip_prefix("</").is_some_and(|a| has_ascii_prefix(a, b"script")) && is_script_boundary(b, pos + 8) {
          state = ScriptState::Escaped;
          esc_start = pos + 9;
          i = pos + 9;
        } else {
          i = pos + 1;
        }
      }
    }
  }
  None
}

/// Scans the next HTML attribute from a tag header slice, returning `(name, optional_value, rest)`.
pub fn scan_html_attr(mut s: &str) -> Option<(&str, Option<&str>, &str)> {
  loop {
    s = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
    if s.is_empty() {
      return None;
    }
    let nn = s.find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '/')).unwrap_or(s.len());
    if nn == 0 {
      s = &s[1..];
      continue;
    }
    let name = &s[..nn];
    s = s[nn..].trim_start();
    let val = s.strip_prefix('=').map(|a| {
      let a = a.trim_start();
      let (v, rest) = if let Some(&q @ (b'"' | b'\'')) = a.as_bytes().first() {
        let e = memchr(q, &a.as_bytes()[1..]).unwrap_or(a.len() - 1);
        (&a[1..1 + e], &a[(e + 2).min(a.len())..])
      } else {
        a.split_at(a.find(|c: char| c.is_ascii_whitespace()).unwrap_or(a.len()))
      };
      s = rest;
      v
    });
    return Some((name, val, s));
  }
}

fn skip_drop<'a>(mut r: &'a str, tag: &str, nested: bool) -> &'a str {
  if tag.eq_ignore_ascii_case("plaintext") {
    return "";
  }
  if !nested {
    return if tag.eq_ignore_ascii_case("script") { find_script_tag_close(r) } else { find_raw_tag_close(r, tag) }.map_or("", |(_, e)| &r[e..]);
  }
  let mut d = 1usize;
  while d > 0 {
    let Some(lt) = memchr(b'<', r.as_bytes()) else { return "" };
    let from_lt = &r[lt..];
    if from_lt[1..].starts_with(['!', '?']) {
      r = scan_markup_decl(from_lt).map_or("", |len| &from_lt[len..]);
    } else {
      match scan_close_tag_inner(from_lt, tag) {
        CloseTagScan::Matched(len) => {
          r = &from_lt[len..];
          d -= 1;
        }
        CloseTagScan::NoGt => return "",
        CloseTagScan::NoMatch if from_lt.as_bytes().get(1).is_some_and(u8::is_ascii_alphabetic) => {
          let Some((h, t, sc)) = scan_tag_open(&from_lt[1..]) else { return "" };
          let n = name_len(h);
          r = t;
          if is_tag_boundary(h, n, false) {
            if classify_tag(&h[..n]) == TagKind::RawDrop {
              r = skip_drop(r, &h[..n], false);
            } else if h[..n].eq_ignore_ascii_case(tag) && !sc {
              d += 1;
            }
          }
        }
        CloseTagScan::NoMatch => r = &from_lt[1..],
      }
    }
  }
  r
}

fn write_attrs(mut s: &str, out: &mut String) {
  while let Some((name, val, rest)) = scan_html_attr(s) {
    s = rest;
    if valid_name(name) && (has_ascii_prefix(name, b"aria-") || has_ascii_prefix(name, b"data-") || is_allowed_attr(name)) {
      out.push(' ');
      push_ascii_lowercase(name, out);
      if let Some(rv) = val {
        out.push_str("=\"");
        write_escaped_attr(&clean_attr(name, &decode_entities(rv)), out);
        out.push('"');
      }
    }
  }
}

pub fn sanitize_html_fragment(html: &str) -> String {
  let (mut out, mut r) = (String::with_capacity(html.len()), html);
  while let Some(lt) = memchr(b'<', r.as_bytes()) {
    write_escaped_text(&decode_entities(&r[..lt]), &mut out);
    let from_lt = &r[lt..];
    r = &from_lt[1..];
    if r.starts_with(['!', '?']) {
      r = scan_markup_decl(from_lt).map_or("", |len| &from_lt[len..]);
    } else if let Some(a) = r.strip_prefix('/') {
      let Some(gt) = memchr(b'>', a.as_bytes()) else { return out };
      let tag = &a[..name_len(a)];
      r = &a[gt + 1..];
      if classify_tag(tag) == TagKind::Allowed {
        out.push_str("</");
        push_ascii_lowercase(tag, &mut out);
        out.push('>');
      }
    } else if r.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
      let Some((h, t, sc)) = scan_tag_open(r) else { return out };
      let (tag, attrs) = h.split_at(name_len(h));
      r = t;
      match classify_tag(tag) {
        TagKind::RawDrop => r = skip_drop(r, tag, false),
        TagKind::NestedDrop if !sc => r = skip_drop(r, tag, true),
        TagKind::Allowed | TagKind::AllowedVoid => {
          out.push('<');
          push_ascii_lowercase(tag, &mut out);
          write_attrs(attrs, &mut out);
          out.push('>');
        }
        TagKind::NestedDrop | TagKind::Other => {}
      }
    } else {
      out.push_str("&lt;");
    }
  }
  write_escaped_text(&decode_entities(r), &mut out);
  out
}
