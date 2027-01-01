mod entities;
mod html5;
mod ns;

use crate::{
  escape::{first_mask_offset, has_zero_byte},
  sanitize::{TagFlag, TagFlags, has_ascii_prefix},
};
pub use entities::{decode_entities, decode_entities_strict, decode_named_entity};
pub use html5::{CleanHtmlScanState, CleanHtmlValidator, scan_clean_html_chunk};
pub(crate) use html5::{Html5Op, Html5Scanner, Html5State, TemplateScanState};
use memchr::{memchr, memchr2, memchr3};
use ns::{FixedNsScope, Stack, TagMatch, TagPending, VecNsScope, foreign_raw_kind};
use std::prelude::v1::*;
const B_WS: u8 = 1 << 0;
const B_BOUNDARY: u8 = 1 << 1;
const B_ATTR_STOP: u8 = 1 << 2;
const B_TAG_CHAR: u8 = 1 << 3;
const BYTE_CLASS: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    let b = i as u8;
    let mut f = 0u8;
    if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C) {
      f |= B_WS | B_BOUNDARY | B_ATTR_STOP;
    }
    if matches!(b, b'/' | b'>') {
      f |= B_BOUNDARY | B_ATTR_STOP;
    }
    if matches!(b, b'=' | b'"' | b'\'' | b'{' | b'}') {
      f |= B_ATTR_STOP;
    }
    if b.is_ascii_alphanumeric() || b == b'-' {
      f |= B_TAG_CHAR;
    }
    t[i] = f;
    i += 1;
  }
  t
};
#[inline(always)]
const fn is_boundary_byte(c: u8) -> bool {
  (BYTE_CLASS[c as usize] & B_BOUNDARY) != 0
}
#[inline(always)]
const fn is_tag_name_byte(c: u8) -> bool {
  (BYTE_CLASS[c as usize] & B_TAG_CHAR) != 0
}
#[inline(always)]
const fn is_ascii_ws(c: u8) -> bool {
  (BYTE_CLASS[c as usize] & B_WS) != 0
}
#[inline]
fn is_tag_match(s: &str, pre: &str, tag: &[u8], allow_eof: bool) -> bool {
  s.strip_prefix(pre).is_some_and(|a| has_ascii_prefix(a, tag) && a.as_bytes().get(tag.len()).map_or(allow_eof, |&c| is_boundary_byte(c)))
}
#[inline]
fn first_match<T: Copy>(items: &[T], mut f: impl FnMut(T) -> TagMatch) -> TagMatch {
  items.iter().copied().map(&mut f).find(|&m| m != TagMatch::None).unwrap_or(TagMatch::None)
}
fn tail_window(bytes: &[u8], max: usize) -> (&[u8], bool) {
  (bytes.get(bytes.len().saturating_sub(max)..).unwrap_or(bytes), bytes.len() > max)
}
fn gt_script_esc_u8(st: &mut u8) {
  *st = match *st {
    1 | 2 | 5 | 8 => 0,
    6.. => 6,
    _ => 3,
  };
}
pub fn html_tag_name_len(s: &str) -> usize {
  if s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) { 1 + s.as_bytes()[1..].iter().take_while(|&&b| !is_boundary_byte(b)).count() } else { 0 }
}
#[inline(always)]
fn find_close_quote<const STOP_LT: bool>(b: &[u8], start: usize, q: u8) -> Option<usize> {
  let rest = &b[start..];
  if STOP_LT { memchr2(b'<', q, rest).filter(|&rel| rest[rel] == q).map(|rel| start + rel) } else { memchr(q, rest).map(|r| start + r) }
}
/// Scans an HTML or component start-tag header starting immediately after `<` (or `<TagName`),
/// optionally invoking `brace_hook` on `{` to skip balanced template interpolations.
#[inline]
pub fn scan_tag_open_with(s: &str, brace_hook: Option<fn(&str) -> Option<usize>>) -> Result<(&str, &str, bool), TagOpenError> {
  if brace_hook.is_some() { scan_tag_open_inner::<true>(s, brace_hook) } else { scan_tag_open_inner::<false>(s, None) }
}
#[inline(always)]
const fn is_attr_stop(b: u8) -> bool {
  (BYTE_CLASS[b as usize] & B_ATTR_STOP) != 0
}
fn is_foreign_font_breakout_attr(name: &[u8]) -> bool {
  matches!(name.len(), 4 | 5) && (name.eq_ignore_ascii_case(b"color") || name.eq_ignore_ascii_case(b"face") || name.eq_ignore_ascii_case(b"size"))
}
fn is_html_annotation_encoding(val: &[u8]) -> bool {
  val.eq_ignore_ascii_case(b"text/html") || val.eq_ignore_ascii_case(b"application/xhtml+xml")
}
pub fn scan_close_tag_status(src: &str, tag: &str) -> CloseTagScan {
  scan_close_tag_inner(src, tag, false)
}
pub fn scan_close_tag_exact_status(src: &str, tag: &str) -> CloseTagScan {
  scan_close_tag_inner(src, tag, true)
}
pub fn scan_close_tag(src: &str, tag: &str) -> Option<usize> {
  if let CloseTagScan::Matched(n) = scan_close_tag_inner(src, tag, false) { Some(n) } else { None }
}
pub fn scan_close_tag_exact(src: &str, tag: &str) -> Option<usize> {
  if let CloseTagScan::Matched(n) = scan_close_tag_inner(src, tag, true) { Some(n) } else { None }
}
/// Scans an HTML markup declaration (`<!...>` or `<?...>`, including comments and CDATA) starting at `<`.
pub fn scan_markup_decl(src: &str) -> Option<usize> {
  scan_markup_decl_in(src, true)
}

/// Lightweight, allocation-free HTML5 foreign-namespace tracker for `<svg>` and `<math>` content.
#[derive(Clone, Copy, Default)]
pub struct ForeignNsTracker(FixedNsScope);
impl ForeignNsTracker {
  #[inline(always)]
  pub fn in_foreign(&self) -> bool {
    self.0.in_foreign()
  }
  #[inline(always)]
  pub fn suppresses_nonce(&self) -> bool {
    self.0.suppresses_foreign_raw()
  }
  #[inline(always)]
  pub fn is_root(&self) -> bool {
    self.0.is_root()
  }
  #[inline(always)]
  pub fn reset(&mut self) {
    self.0.reset();
  }
  /// Returns `true` if the given start tag and raw attribute slice would break out of foreign content into HTML.
  pub fn would_breakout(&self, tag: &str, attrs: &str) -> bool {
    if !self.0.in_foreign() {
      return false;
    }
    let pending = self.0.ns.hit(true, tag.as_bytes());
    pending == TagPending::BreakoutForeign || (pending == TagPending::ForeignFont && match_foreign_attrs(pending, attrs))
  }
  /// Advances foreign namespace state on an HTML/foreign start tag. Returns `true` if a breakout occurred.
  pub fn on_open(&mut self, tag: &str, attrs: &str, self_closing: bool) -> bool {
    let tb = tag.as_bytes();
    if self.0.in_foreign() {
      let pending = self.0.ns.hit(true, tb);
      let attr_hit = match_foreign_attrs(pending, attrs);
      return self.0.apply_foreign_open::<true>(tb, pending, self_closing, attr_hit);
    }
    if tb.eq_ignore_ascii_case(b"template") {
      self.0.tmpl_ns.push((self.0.ns.len, self.0.ns.overflow));
      return false;
    }
    if !self_closing {
      let pending = self.0.ns.hit(true, tb);
      if matches!(pending, TagPending::OpenNs(_)) {
        self.0.ns.apply_ns_pending(pending, false, false);
      }
    }
    false
  }
  /// Advances foreign namespace state on an HTML/foreign close tag.
  pub fn on_close(&mut self, tag: &str) {
    let _ = self.0.apply_close_tag(tag.as_bytes());
  }
}
pub fn find_head_close(s: &str) -> Option<usize> {
  find_doc_markers_inner(s, true, false, false, false, false).head_close
}
pub(crate) struct DocMarkers {
  pub(crate) head_close: Option<usize>,
  pub(crate) html_span: Option<Span>,
  pub(crate) body_span: Option<Span>,
  #[cfg(feature = "json")]
  pub(crate) import_map_pos: Option<usize>,
}
pub(crate) fn find_doc_markers(s: &str, want_head: bool, want_html: bool, want_body: bool, want_import_map: bool) -> DocMarkers {
  find_doc_markers_inner(s, want_head, want_html, want_body, want_import_map, true)
}
fn step_script_esc_u8(st: &mut u8, bytes: &[u8]) {
  let (tail, reset) = tail_window(bytes, 3);
  if reset {
    *st = if *st >= 6 { 6 } else { 3 };
  }
  for &c in tail {
    *st = match (c, *st) {
      (b'-', s) => [0, 2, 5, 4, 5, 5, 7, 8, 8][(s as usize).min(8)],
      (_, 6..) => 6,
      (_, 1..) => 3,
      _ => 0,
    };
  }
}
fn step_comment(st: &mut (u8, u8), bytes: &[u8]) {
  let (tail, reset) = tail_window(bytes, 3);
  if reset {
    *st = (2, 0);
  }
  for &c in tail {
    *st = match (*st, c) {
      ((0, _), b'-') => (1, 1),
      ((_, 3), b'-') => (2, 1),
      ((_, d), b'-') => (2, (d + 1).min(2)),
      ((_, 2), b'!') => (2, 3),
      _ => (2, 0),
    };
  }
}
fn step_tag_attr_state(st: u8, c: u8) -> u8 {
  match (st, c) {
    (2, _) if c.is_ascii_whitespace() => 3,
    (0 | 5 | 6, _) if c.is_ascii_whitespace() => 1,
    (2 | 3, b'=') => 4,
    (1 | 3 | 6, _) if !c.is_ascii_whitespace() => 2,
    (4, _) if !c.is_ascii_whitespace() => 5,
    _ => st,
  }
}
#[inline]
fn advance_tag_state_no_eq(mut st: u8, mut seg: &[u8]) -> u8 {
  if st == 5 {
    let Some(ws) = seg.iter().position(u8::is_ascii_whitespace) else { return 5 };
    (st, seg) = (1, &seg[ws + 1..]);
  } else if st == 0 {
    let Some(pos) = seg.iter().position(|&c| c.is_ascii_whitespace() || c == b'/') else { return 0 };
    (st, seg) = (if seg[pos] == b'/' { 6 } else { 1 }, &seg[pos + 1..]);
  }
  if seg.is_empty() {
    return st;
  }
  match seg.iter().rposition(|c| !c.is_ascii_whitespace()) {
    None => [0, 1, 3, 3, 4, 5, 1][st as usize],
    Some(p) if seg[p] == b'/' => {
      if p + 1 < seg.len() {
        1
      } else {
        6
      }
    }
    Some(p) => {
      if p + 1 < seg.len() {
        3
      } else {
        2
      }
    }
  }
}
#[inline(always)]
fn skip_quoted_string(bytes: &[u8], q: u8, mut cur: usize) -> Option<usize> {
  loop {
    cur += memchr2(q, b'\\', &bytes[cur..])?;
    if bytes[cur] == b'\\' { cur = (cur + 2 <= bytes.len()).then_some(cur + 2)? } else { return Some(cur + 1) }
  }
}
/// Scans `bytes` outside quoted string literals (`"..."` / `'...'` with `\` escapes),
/// returning the first byte index where `f(idx, byte)` returns `true`.
pub fn scan_unquoted_bytes(bytes: &[u8], mut f: impl FnMut(usize, u8) -> bool) -> Option<usize> {
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b @ (b'"' | b'\'') => i = skip_quoted_string(bytes, b, i + 1)?,
      b if f(i, b) => return Some(i),
      _ => i += 1,
    }
  }
  None
}
/// Finds the matching `}` for an already-opened `{`, skipping nested `{...}` and quoted strings.
pub fn find_closing_brace(text: &str) -> Option<usize> {
  let (bytes, mut depth, mut i) = (text.as_bytes(), 0usize, 0usize);
  'outer: while i < bytes.len() {
    let (chunks, rem) = bytes[i..].as_chunks::<8>();
    let mut base = i;
    for chunk in chunks {
      let w = u64::from_le_bytes(*chunk);
      let mut m = has_zero_byte(w ^ 0x7B7B_7B7B_7B7B_7B7B) | has_zero_byte(w ^ 0x7D7D_7D7D_7D7D_7D7D) | has_zero_byte(w ^ 0x2222_2222_2222_2222) | has_zero_byte(w ^ 0x2727_2727_2727_2727);
      while m != 0 {
        let pos = base + first_mask_offset(m);
        m &= m - 1;
        match bytes[pos] {
          b'{' => depth += 1,
          b'}' if depth == 0 => return Some(pos),
          b'}' => depth -= 1,
          q => {
            i = skip_quoted_string(bytes, q, pos + 1)?;
            continue 'outer;
          }
        }
      }
      base += 8;
    }
    for (j, &c) in rem.iter().enumerate() {
      match c {
        b'{' => depth += 1,
        b'}' if depth == 0 => return Some(base + j),
        b'}' => depth -= 1,
        b'"' | b'\'' => {
          i = skip_quoted_string(bytes, c, base + j + 1)?;
          continue 'outer;
        }
        _ => {}
      }
    }
    return None;
  }
  None
}
enum TagScanStop {
  Gt(usize, bool),
  Quote(usize, u8),
  Lt(usize),
  Brace(usize),
  Eof,
}
#[inline(always)]
fn scan_tag_unquoted_kernel<const STOP_LT: bool, const STOP_BRACE: bool>(b: &[u8], mut p: usize, st: &mut u8) -> TagScanStop {
  while p < b.len() {
    if *st == 4 {
      p += b[p..].iter().take_while(|c| c.is_ascii_whitespace()).count();
      if p >= b.len() {
        return TagScanStop::Eof;
      }
      match b[p] {
        c @ (b'"' | b'\'') => {
          let Some(q_pos) = find_close_quote::<STOP_LT>(b, p + 1, c) else { return TagScanStop::Quote(p, c) };
          (*st, p) = (1, q_pos + 1);
        }
        b'>' => return TagScanStop::Gt(p, false),
        b'<' if STOP_LT => return TagScanStop::Lt(p),
        b'{' if STOP_BRACE => return TagScanStop::Brace(p),
        _ => (*st, p) = (5, p + 1),
      }
      continue;
    }
    let delim = match (STOP_LT, STOP_BRACE) {
      (true, _) => memchr3(b'>', b'<', b'=', &b[p..]),
      (false, true) => memchr3(b'>', b'=', b'{', &b[p..]),
      _ => memchr2(b'>', b'=', &b[p..]),
    };
    let Some(rel) = delim else {
      if STOP_LT {
        *st = advance_tag_state_no_eq(*st, &b[p..]);
      }
      return TagScanStop::Eof;
    };
    let pos = p + rel;
    match b[pos] {
      b'>' => {
        let seg = &b[p..pos];
        let sc = if seg.is_empty() { *st == 6 } else { seg[seg.len() - 1] == b'/' && (*st != 5 || seg.iter().any(u8::is_ascii_whitespace)) };
        return TagScanStop::Gt(pos, sc);
      }
      b'<' if STOP_LT => {
        *st = advance_tag_state_no_eq(*st, &b[p..pos]);
        return TagScanStop::Lt(pos);
      }
      b'{' if STOP_BRACE => return TagScanStop::Brace(pos),
      _ => {
        let next_st = if matches!(*st, 1..=3) && pos > p && (b[pos - 1] > b'/' || (!b[pos - 1].is_ascii_whitespace() && b[pos - 1] != b'/')) {
          4
        } else {
          step_tag_attr_state(advance_tag_state_no_eq(*st, &b[p..pos]), b'=')
        };
        (*st, p) = (next_st, pos + 1);
        if next_st == 4 && p < b.len() && matches!(b[p], b'"' | b'\'') {
          let c = b[p];
          let Some(q_pos) = find_close_quote::<STOP_LT>(b, p + 1, c) else { return TagScanStop::Quote(p, c) };
          (*st, p) = (1, q_pos + 1);
        }
      }
    }
  }
  TagScanStop::Eof
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagOpenError {
  UnclosedQuote(usize),
  UnbalancedBrace(usize),
  UnclosedTag,
}
#[inline(always)]
fn scan_tag_open_inner<const HAS_BRACE: bool>(s: &str, brace_hook: Option<fn(&str) -> Option<usize>>) -> Result<(&str, &str, bool), TagOpenError> {
  let (b, mut p, mut st) = (s.as_bytes(), 0usize, 0u8);
  while p < b.len() {
    match b[p] {
      b'>' => return Ok((&s[..p], &s[p + 1..], false)),
      c if c.is_ascii_whitespace() => {
        (p, st) = (p + 1, 1);
        break;
      }
      b'/' => break,
      b'{' if HAS_BRACE => break,
      _ => p += 1,
    }
  }
  loop {
    match scan_tag_unquoted_kernel::<false, HAS_BRACE>(b, p, &mut st) {
      TagScanStop::Gt(pos, sc) => return Ok((&s[..if sc { pos - 1 } else { pos }], &s[pos + 1..], sc)),
      TagScanStop::Quote(pos, _) => return Err(TagOpenError::UnclosedQuote(pos)),
      TagScanStop::Brace(pos) => {
        let Some(hook) = brace_hook else { return Err(TagOpenError::UnclosedTag) };
        (p, st) = (pos + 2 + hook(&s[pos + 1..]).ok_or(TagOpenError::UnbalancedBrace(pos))?, 1);
      }
      TagScanStop::Lt(_) | TagScanStop::Eof => return Err(TagOpenError::UnclosedTag),
    }
  }
}
/// Scans an HTML markup declaration (`<!...>` or `<?...>`) starting at `<`, honoring CDATA only when `allow_cdata` is `true`.
pub fn scan_markup_decl_in(src: &str, allow_cdata: bool) -> Option<usize> {
  let r = src.strip_prefix('<')?;
  if let Some(after) = r.strip_prefix("!--") {
    let (b, mut i, mut st) = (after.as_bytes(), 0usize, (0u8, 0u8));
    while let Some(rel) = memchr(b'>', &b[i..]) {
      step_comment(&mut st, &b[i..i + rel]);
      if st.0 < 2 || st.1 >= 2 {
        return Some(5 + i + rel);
      }
      (st, i) = ((2, 0), i + rel + 1);
    }
    None
  } else if allow_cdata && let Some(after) = r.strip_prefix("![CDATA[") {
    after.find("]]>").map(|n| 12 + n)
  } else if r.starts_with(['!', '?']) {
    memchr(b'>', r.as_bytes()).map(|i| i + 2)
  } else {
    None
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseTagScan {
  Matched(usize),
  NoMatch,
  NoGt,
}
fn scan_close_tag_inner(src: &str, tag: &str, exact: bool) -> CloseTagScan {
  let Some(rest) = src.strip_prefix("</") else { return CloseTagScan::NoMatch };
  if !(if exact { rest.starts_with(tag) } else { has_ascii_prefix(rest, tag.as_bytes()) }) {
    return CloseTagScan::NoMatch;
  }
  let after = &rest[tag.len()..];
  match after.as_bytes().first() {
    Some(b'>') => CloseTagScan::Matched(tag.len() + 3),
    Some(&b) if b.is_ascii_whitespace() || b == b'/' => {
      let mut st = if b == b'/' { 6u8 } else { 1u8 };
      match scan_tag_unquoted_kernel::<false, false>(after.as_bytes(), 1, &mut st) {
        TagScanStop::Gt(pos, _) => CloseTagScan::Matched(tag.len() + 3 + pos),
        TagScanStop::Quote(..) | TagScanStop::Eof | TagScanStop::Lt(_) | TagScanStop::Brace(_) => CloseTagScan::NoGt,
      }
    }
    _ => CloseTagScan::NoMatch,
  }
}
/// Finds the first quote-aware HTML5 `</tag...>` closing tag in `src`, returning `(start_offset, end_offset)`.
pub fn find_raw_tag_close(src: &str, tag: &str) -> Option<(usize, usize)> {
  let (b, is_script, mut i, mut esc) = (src.as_bytes(), tag.eq_ignore_ascii_case("script"), 0, 0u8);
  while let Some(rel) = if esc > 0 { memchr2(b'<', b'>', &b[i..]) } else { memchr(b'<', &b[i..]) } {
    let pos = i + rel;
    if esc > 0 {
      step_script_esc_u8(&mut esc, &b[i..pos]);
    }
    if esc > 0 && b[pos] == b'>' {
      gt_script_esc_u8(&mut esc);
      i = pos + 1;
    } else if is_script && esc == 0 && src[pos..].starts_with("<!--") {
      (esc, i) = (1, pos + 4);
    } else if esc >= 6 && is_tag_match(&src[pos..], "</", b"script", false) {
      (esc, i) = (3, pos + 8);
    } else if esc < 6 {
      match scan_close_tag_inner(&src[pos..], tag, false) {
        CloseTagScan::Matched(len) => return Some((pos, pos + len)),
        CloseTagScan::NoGt => return None,
        CloseTagScan::NoMatch if is_script && esc > 0 && is_tag_match(&src[pos..], "<", b"script", false) => (esc, i) = (6, pos + 7),
        CloseTagScan::NoMatch => {
          if esc > 0 {
            step_script_esc_u8(&mut esc, b"<");
          }
          i = pos + 1;
        }
      }
    } else {
      step_script_esc_u8(&mut esc, b"<");
      i = pos + 1;
    }
  }
  None
}
fn match_foreign_attrs(pending: TagPending, attrs: &str) -> bool {
  let mut seen = false;
  match pending {
    TagPending::ForeignFont => for_each_html_attr(attrs, |n, _| is_foreign_font_breakout_attr(n.as_bytes())),
    TagPending::MathAnnotationXml => for_each_html_attr(attrs, |n, v| {
      !seen && n.eq_ignore_ascii_case("encoding") && {
        seen = true;
        v.is_some_and(|v| is_html_annotation_encoding(decode_entities(v).as_bytes()))
      }
    }),
    _ => false,
  }
}
fn find_doctype_end(s: &str) -> usize {
  let (b, mut i) = (s.as_bytes(), if s.starts_with('\u{feff}') { 3 } else { 0 });
  loop {
    i += b[i..].iter().take_while(|c| c.is_ascii_whitespace()).count();
    let rest = &s[i..];
    if rest.starts_with("<!--") {
      let Some(len) = scan_markup_decl(rest) else { return 0 };
      i += len;
    } else if has_ascii_prefix(rest, b"<!doctype") && rest.as_bytes().get(9).is_some_and(|&c| c.is_ascii_whitespace() || c == b'>') {
      return scan_markup_decl(rest).map_or(0, |len| i + len);
    } else {
      return 0;
    }
  }
}
type Span = (usize, usize);
#[cfg(feature = "json")]
fn is_charset_meta_attrs(attrs: &str) -> bool {
  for_each_html_attr(attrs, |name, val| name.eq_ignore_ascii_case("charset") || (name.eq_ignore_ascii_case("http-equiv") && val.is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case("content-type"))))
}
#[cfg(feature = "json")]
pub(crate) fn leading_charset_meta_end(s: &str) -> usize {
  let b = s.as_bytes();
  let (mut i, mut last_meta_end) = (0usize, 0usize);
  loop {
    i += b[i..].iter().take_while(|c| c.is_ascii_whitespace()).count();
    let rest = &s[i..];
    if rest.starts_with("<!--") {
      let Some(len) = scan_markup_decl(rest) else { break };
      i += len;
      continue;
    }
    if !is_tag_match(rest, "<", b"meta", false) {
      break;
    }
    let Ok((attrs, after, _)) = scan_tag_open_with(&rest[5..], None) else { break };
    if !is_charset_meta_attrs(attrs) {
      break;
    }
    let end = s.len() - after.len();
    last_meta_end = end;
    i = end;
  }
  last_meta_end
}
fn find_doc_markers_inner(s: &str, want_head: bool, want_html: bool, want_body: bool, want_import_map: bool, fallback_doctype: bool) -> DocMarkers {
  let (mut head_close, mut html_span, mut body_span) = (None, None, None);
  #[cfg(feature = "json")]
  let mut import_map_pos = None;
  #[cfg(not(feature = "json"))]
  let want_import_map = {
    let _ = want_import_map;
    false
  };
  if want_head || want_html || want_body || want_import_map {
    let _ = Html5Scanner::scan_tags::<true, false, _>(s, |is_open, tag, pos, attr_start, attr_end, sc| {
      let flags = TagFlags::from(tag);
      #[cfg(feature = "json")]
      if want_import_map && import_map_pos.is_none() {
        if is_open && flags.has(TagFlag::Head) {
          let after = attr_end + usize::from(sc) + 1;
          import_map_pos = Some(after + leading_charset_meta_end(&s[after..]));
        } else if (!is_open && flags.has(TagFlag::Head)) || (is_open && (flags.has(TagFlag::Body) || tag.eq_ignore_ascii_case("script"))) {
          import_map_pos = Some(pos);
        }
      }
      #[cfg(not(feature = "json"))]
      let _ = sc;
      if is_open && flags.has(TagFlag::Body) {
        body_span = body_span.or_else(|| want_body.then_some((attr_start, attr_end)));
        return Some(());
      } else if is_open && want_html && flags.has(TagFlag::Html) {
        html_span.get_or_insert((attr_start, attr_end));
      } else if !is_open && want_head && flags.has(TagFlag::Head) {
        head_close.get_or_insert(pos);
      }
      #[cfg(feature = "json")]
      let map_done = !want_import_map || import_map_pos.is_some();
      #[cfg(not(feature = "json"))]
      let map_done = true;
      ((!want_head || head_close.is_some()) && (!want_html || html_span.is_some()) && (!want_body || body_span.is_some()) && map_done).then_some(())
    });
  }
  DocMarkers {
    head_close: if fallback_doctype && want_head { Some(head_close.unwrap_or_else(|| find_doctype_end(s))) } else { head_close },
    html_span,
    body_span,
    #[cfg(feature = "json")]
    import_map_pos: if want_import_map { Some(import_map_pos.unwrap_or_else(|| find_doctype_end(s))) } else { None },
  }
}
#[cfg(feature = "json")]
pub(crate) fn find_import_map_insert_pos(s: &str) -> usize {
  find_doc_markers_inner(s, false, false, false, true, false).import_map_pos.unwrap_or(0)
}
pub(crate) fn validate_script_style_nonce_offsets(src: &str, offsets: &[usize]) -> bool {
  if offsets.is_empty() {
    return true;
  }
  let b = src.as_bytes();
  let mut prev = 0usize;
  for (i, &off) in offsets.iter().enumerate() {
    if off >= b.len() || b[off] != b'>' || (i > 0 && off <= prev) {
      return false;
    }
    prev = off;
  }
  let mut idx = 0usize;
  let _ = Html5Scanner::scan_tags::<false, true, _>(src, |is_open, tag, _pos, attr_start, attr_end, sc| {
    if !is_open || sc {
      return None;
    }
    if attr_end > offsets[idx] {
      return Some(false);
    }
    if attr_end == offsets[idx] {
      if !(tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("style")) || for_each_html_attr(&src[attr_start..attr_end], |n, _| n.eq_ignore_ascii_case("nonce")) {
        return Some(false);
      }
      idx += 1;
      if idx == offsets.len() {
        return Some(true);
      }
    }
    None
  });
  idx == offsets.len()
}
pub(crate) fn for_each_html_attr<'a>(s: &'a str, mut f: impl FnMut(&'a str, Option<&'a str>) -> bool) -> bool {
  let (b, mut pos) = (s.as_bytes(), 0usize);
  while pos < b.len() {
    pos += b[pos..].iter().take_while(|&&c| c.is_ascii_whitespace() || c == b'/').count();
    if pos >= b.len() {
      break;
    }
    match scan_html_attr_with(s, pos, b.len(), |_, _| Ok(Some(1))) {
      Ok(Some(a)) if f(a.name, a.val.map(|v| &s[v.content_start..v.content_end])) => return true,
      Ok(Some(a)) => pos = a.next,
      Ok(None) => pos += 1,
      Err(_) => break,
    }
  }
  false
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtmlAttrVal {
  pub raw_start: usize,
  pub quote: Option<char>,
  pub content_start: usize,
  pub content_end: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtmlAttr<'a> {
  pub name: &'a str,
  pub after_name: usize,
  pub val: Option<HtmlAttrVal>,
  pub next: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrScanError {
  MissingValue(usize),
  UnclosedQuote(usize),
  UnbalancedBrace(usize),
}
/// Scans one HTML attribute starting at `start` within `src[..end]`.
#[inline]
pub fn scan_html_attr_with<'a>(src: &'a str, start: usize, end: usize, mut on_brace: impl FnMut(&str, bool) -> Result<Option<usize>, ()>) -> Result<Option<HtmlAttr<'a>>, AttrScanError> {
  let (slice, mut p) = (&src.as_bytes()[..end], start);
  p += slice[p..].iter().take_while(|&&b| !is_attr_stop(b)).count();
  if p == start {
    return Ok(None);
  }
  let (name, after_name) = (&src[start..p], p);
  p += slice[p..].iter().take_while(|b| b.is_ascii_whitespace()).count();
  if p >= slice.len() || slice[p] != b'=' {
    return Ok(Some(HtmlAttr { name, after_name, val: None, next: after_name }));
  }
  p += 1 + slice[p + 1..].iter().take_while(|b| b.is_ascii_whitespace()).count();
  let (val_start, qb) = (p, *slice.get(p).ok_or(AttrScanError::MissingValue(p))?);
  if matches!(qb, b'"' | b'\'') {
    let mut cur = val_start + 1;
    while let Some(off) = memchr2(qb, b'{', &slice[cur..]) {
      cur += off;
      if slice[cur] == qb {
        return Ok(Some(HtmlAttr { name, after_name, val: Some(HtmlAttrVal { raw_start: val_start, quote: Some(qb as char), content_start: val_start + 1, content_end: cur }), next: cur + 1 }));
      }
      cur += on_brace(&src[cur..end], true).map_err(|()| AttrScanError::UnbalancedBrace(cur))?.ok_or(AttrScanError::UnclosedQuote(val_start))?;
    }
    return Err(AttrScanError::UnclosedQuote(val_start));
  }
  let mut cur = val_start;
  while cur < slice.len() {
    cur += slice[cur..].iter().take_while(|&&b| !is_attr_stop(b)).count();
    match slice.get(cur).copied() {
      Some(b'=' | b'}' | b'"' | b'\'') => cur += 1,
      Some(b'/') if slice.get(cur + 1) != Some(&b'>') => cur += 1,
      Some(b'{') => {
        let Some(adv) = on_brace(&src[cur..end], false).map_err(|()| AttrScanError::UnbalancedBrace(cur))? else { break };
        cur += adv;
        if slice.get(cur).is_none_or(u8::is_ascii_whitespace) {
          break;
        }
      }
      _ => break,
    }
  }
  if val_start == cur {
    return Err(AttrScanError::MissingValue(val_start));
  }
  Ok(Some(HtmlAttr { name, after_name, val: Some(HtmlAttrVal { raw_start: val_start, quote: None, content_start: val_start, content_end: cur }), next: cur }))
}
