use crate::{
  escape::{first_mask_offset, has_zero_byte},
  sanitize::{TagFlags, has_ascii_prefix},
};
use memchr::{memchr, memchr2, memchr3};
use std::{borrow::Cow, prelude::v1::*};
#[inline]
fn is_boundary_byte(c: u8) -> bool {
  c.is_ascii_whitespace() || matches!(c, b'/' | b'>')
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
fn is_attr_stop(b: u8) -> bool {
  matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C | b'=' | b'>' | b'/' | b'"' | b'\'' | b'{' | b'}')
}
pub(crate) fn is_foreign_font_breakout_attr(name: &[u8]) -> bool {
  matches!(name.len(), 4 | 5) && (name.eq_ignore_ascii_case(b"color") || name.eq_ignore_ascii_case(b"face") || name.eq_ignore_ascii_case(b"size"))
}
pub(crate) fn is_html_annotation_encoding(val: &[u8]) -> bool {
  val.eq_ignore_ascii_case(b"text/html") || val.eq_ignore_ascii_case(b"application/xhtml+xml")
}
pub fn decode_entities(s: &str) -> Cow<'_, str> {
  decode_entities_inner::<false>(s).unwrap_or(Cow::Borrowed(s))
}
pub fn decode_entities_strict(s: &str) -> Option<Cow<'_, str>> {
  decode_entities_inner::<true>(s)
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
pub fn find_head_close(s: &str) -> Option<usize> {
  find_doc_markers_inner(s, true, false, false, false).0
}
pub(crate) fn find_doc_markers(s: &str, want_head: bool, want_html: bool, want_body: bool) -> (Option<usize>, Option<Span>, Option<Span>) {
  find_doc_markers_inner(s, want_head, want_html, want_body, true)
}
const NS_TAGS: [&[u8]; 13] = [b"svg", b"math", b"mglyph", b"malignmark", b"annotation-xml", b"mi", b"mo", b"mn", b"ms", b"mtext", b"foreignobject", b"desc", b"title"];
const FOREIGN_BREAKOUT_TAGS: &[&[u8]] = &[
  b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
  b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
];
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TagPending {
  None,
  OpenTemplate,
  CloseTemplate,
  OpenNs(u8),
  CloseNs(u8),
  BreakoutForeign,
  ForeignFont,
  MathAnnotationXml,
  OpenRaw(&'static str),
  CloseRaw,
  OpenNoscript,
  CloseNoscript,
  OpenForeignRaw(&'static str),
  CloseForeignRaw(&'static str),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum TagMatch {
  None,
  Partial,
  Hit(TagPending),
}
impl TagMatch {
  #[inline]
  fn or_else(self, f: impl FnOnce() -> Self) -> Self {
    if self != Self::None { self } else { f() }
  }
}
pub(crate) struct NsStack {
  stack: [u8; 64],
  len: u8,
  overflow: usize,
}
impl Default for NsStack {
  fn default() -> Self {
    Self { stack: [0; 64], len: 0, overflow: 0 }
  }
}
impl NsStack {
  #[inline(always)]
  pub(crate) fn reset(&mut self) {
    (self.len, self.overflow) = (0, 0);
  }
  fn top(&self) -> Option<u8> {
    self.len.checked_sub(1).map(|i| self.stack[i as usize])
  }
  #[inline(always)]
  pub(crate) fn in_foreign(&self) -> bool {
    self.overflow > 0 || self.top().is_some_and(|f| f <= 3)
  }
  #[inline(always)]
  pub(crate) fn is_root(&self) -> bool {
    self.len == 0 && self.overflow == 0
  }
  fn pop_foreign(&mut self) {
    self.overflow = 0;
    while self.top().is_some_and(|f| f <= 3) {
      self.len -= 1;
    }
  }
  fn push(&mut self, frame: u8) {
    if self.overflow == 0 && (self.len as usize) < 64 {
      (self.stack[self.len as usize], self.len) = (frame, self.len + 1);
    } else if frame <= 3 {
      self.overflow = self.overflow.saturating_add(1);
    }
  }
  fn pop(&mut self, frame: u8) {
    if self.overflow > 0 {
      self.overflow -= usize::from(frame <= 3);
    } else if self.top() == Some(frame) {
      self.len -= 1;
    } else if (1..=9).contains(&frame)
      && self.in_foreign()
      && let Some(idx) = self.stack[..self.len as usize].iter().rposition(|&f| f == frame || !(1..=9).contains(&f)).filter(|&i| self.stack[i] == frame)
    {
      self.len = idx as u8;
    }
  }
  fn classify_tag(&self, is_open: bool, tag: &[u8], complete: bool) -> TagMatch {
    const RAW_TAGS: &[&str] = &["iframe", "noembed", "noframes", "noscript", "plaintext", "script", "style", "textarea", "title", "xmp"];
    const CLOSE_FOREIGN: &[(&[u8], TagPending)] = &[(b"svg", TagPending::CloseNs(0)), (b"math", TagPending::CloseNs(1)), (b"br", TagPending::BreakoutForeign), (b"p", TagPending::BreakoutForeign)];
    const OPEN_HTML: &[(&[u8], TagPending)] = &[(b"template", TagPending::OpenTemplate), (b"svg", TagPending::OpenNs(0)), (b"math", TagPending::OpenNs(1))];
    let (top, foreign) = (self.top(), self.in_foreign());
    let chk = |t: &[u8], p: TagPending| match complete {
      true if tag.eq_ignore_ascii_case(t) => TagMatch::Hit(p),
      false if tag.len() <= t.len() && t[..tag.len()].eq_ignore_ascii_case(tag) => TagMatch::Partial,
      _ => TagMatch::None,
    };
    if !is_open {
      if !foreign {
        return top.filter(|&t| t > 3).map_or(TagMatch::None, |t| chk(NS_TAGS[t as usize], TagPending::CloseNs(t)));
      }
      return first_match(CLOSE_FOREIGN, |(t, p)| chk(t, p)).or_else(|| match (self.overflow, top) {
        (0, Some(t @ (2 | 3))) => chk(NS_TAGS[t as usize], TagPending::CloseNs(t)).or_else(|| first_match(&[5, 6, 7, 8, 9], |f| chk(NS_TAGS[f as usize], TagPending::CloseNs(f)))),
        _ => TagMatch::None,
      });
    }
    if foreign {
      return top
        .filter(|&f| f <= 1)
        .map_or(TagMatch::None, |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f)))
        .or_else(|| chk(b"font", TagPending::ForeignFont))
        .or_else(|| match (self.overflow, top) {
          (0, Some(0)) => first_match(&[10, 11, 12], |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f))),
          (0, Some(1)) => chk(b"annotation-xml", TagPending::MathAnnotationXml).or_else(|| first_match(&[5, 6, 7, 8, 9], |f| chk(NS_TAGS[f as usize], TagPending::OpenNs(f)))),
          _ => TagMatch::None,
        })
        .or_else(|| {
          if complete {
            FOREIGN_BREAKOUT_TAGS.binary_search_by(|cand| cand.iter().copied().cmp(tag.iter().map(u8::to_ascii_lowercase))).ok().map_or(TagMatch::None, |_| TagMatch::Hit(TagPending::BreakoutForeign))
          } else {
            first_match(FOREIGN_BREAKOUT_TAGS, |t| chk(t, TagPending::BreakoutForeign))
          }
        });
    }
    first_match(OPEN_HTML, |(t, p)| chk(t, p))
      .or_else(|| top.filter(|&t| (5..=9).contains(&t)).map_or(TagMatch::None, |_| first_match(&[(b"mglyph" as &[u8], 2u8), (b"malignmark", 3)], |(t, f)| chk(t, TagPending::OpenNs(f)))))
      .or_else(|| first_match(RAW_TAGS, |rt| chk(rt.as_bytes(), TagPending::OpenRaw(rt))))
  }
  pub(crate) fn hit(&self, is_open: bool, tag: &[u8]) -> TagPending {
    if let TagMatch::Hit(p) = self.classify_tag(is_open, tag, true) { p } else { TagPending::None }
  }
  pub(crate) fn apply_ns_pending(&mut self, pending: TagPending, self_closing: bool, attr_matched: bool) {
    match pending {
      TagPending::OpenNs(frame) if !self_closing => self.push(frame),
      TagPending::CloseNs(frame) => self.pop(frame),
      TagPending::BreakoutForeign => self.pop_foreign(),
      TagPending::ForeignFont if attr_matched => self.pop_foreign(),
      TagPending::MathAnnotationXml if attr_matched && !self_closing => self.push(4),
      _ => {}
    }
  }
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
  let fast_end = (cur + 24).min(bytes.len());
  while cur < fast_end {
    match bytes[cur] {
      c if c == q => return Some(cur + 1),
      b'\\' => cur = (cur + 2 <= bytes.len()).then_some(cur + 2)?,
      _ => cur += 1,
    }
  }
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
fn scan_markup_decl_in(src: &str, allow_cdata: bool) -> Option<usize> {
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
/// Decodes a known ASCII HTML named character reference (without leading `&` or trailing `;`).
#[inline(always)]
pub fn decode_named_entity(ent: &[u8]) -> Option<u8> {
  Some(match ent {
    [a, b] => match [a | 0x20, b | 0x20] {
      [b'l', b't'] => b'<',
      [b'g', b't'] => b'>',
      _ => return None,
    },
    [a, b, c] => match [a | 0x20, b | 0x20, c | 0x20] {
      [b'a', b'm', b'p'] => b'&',
      [b't', b'a', b'b'] => b'\t',
      [b's', b'o', b'l'] => b'/',
      _ => return None,
    },
    [a, b, c, d] => match [a | 0x20, b | 0x20, c | 0x20, d | 0x20] {
      [b'q', b'u', b'o', b't'] => b'"',
      [b'a', b'p', b'o', b's'] => b'\'',
      [b'p', b'l', b'u', b's'] => b'+',
      [b'b', b's', b'o', b'l'] => b'\\',
      [b'd', b'a', b's', b'h'] => b'-',
      _ => return None,
    },
    [a, b, c, d, e] if [a | 0x20, b | 0x20, c | 0x20, d | 0x20, e | 0x20] == *b"colon" => b':',
    [a, b, c, d, e, f] => match [a | 0x20, b | 0x20, c | 0x20, d | 0x20, e | 0x20, f | 0x20] {
      [b'h', b'y', b'p', b'h', b'e', b'n'] => b'-',
      [b'd', b'o', b'l', b'l', b'a', b'r'] => b'$',
      [b'l', b'o', b'w', b'b', b'a', b'r'] => b'_',
      _ => return None,
    },
    [a, b, c, d, e, f, g] if [a | 0x20, b | 0x20, c | 0x20, d | 0x20, e | 0x20, f | 0x20, g | 0x20] == *b"newline" => b'\n',
    _ => return None,
  })
}
#[inline(always)]
fn parse_num_entity<const HEX: bool>(rb: &[u8]) -> (usize, u32, bool) {
  let (mut idx, mut val, mut overflow) = (1 + usize::from(HEX), 0u32, false);
  for &c in &rb[idx..] {
    let d = if c.wrapping_sub(b'0') < 10 {
      c - b'0'
    } else if HEX && (c | 0x20).wrapping_sub(b'a') < 6 {
      (c | 0x20) - b'a' + 10
    } else {
      break;
    };
    if val > 0x0010_FFFF {
      overflow = true;
    } else {
      val = if HEX { (val << 4) | u32::from(d) } else { val * 10 + u32::from(d) };
    }
    idx += 1;
  }
  (idx, val, overflow)
}
#[inline(always)]
fn find_next_amp(b: &[u8]) -> Option<usize> {
  let lim = b.len().min(12);
  let mut i = 0;
  while i < lim {
    if b[i] == b'&' {
      return Some(i);
    }
    i += 1;
  }
  if lim == b.len() { None } else { memchr(b'&', &b[lim..]).map(|rel| lim + rel) }
}
#[inline(always)]
fn decode_entities_inner<const STRICT: bool>(s: &str) -> Option<Cow<'_, str>> {
  let sb = s.as_bytes();
  let Some(first) = memchr(b'&', sb) else { return Some(Cow::Borrowed(s)) };
  let mut out = String::with_capacity(sb.len());
  out.push_str(&s[..first]);
  let mut pos = first + 1;
  loop {
    let rb = &sb[pos..];
    let mut adv = 0usize;
    if rb.first() == Some(&b'#') {
      let is_hex = matches!(rb.get(1), Some(b'x' | b'X'));
      let (idx, val, overflow) = if is_hex { parse_num_entity::<true>(rb) } else { parse_num_entity::<false>(rb) };
      if idx > 1 + usize::from(is_hex) {
        if !overflow && val > 0 && val < 0x80 {
          out.push(val as u8 as char);
        } else {
          out.push(if !overflow && val > 0 { char::from_u32(val).unwrap_or('\u{FFFD}') } else { '\u{FFFD}' });
        }
        adv = idx + usize::from(rb.get(idx) == Some(&b';'));
      }
    } else if STRICT && rb.first().is_some_and(u8::is_ascii_alphabetic) {
      let len = rb.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
      if rb.get(len) == Some(&b';') {
        out.push(decode_named_entity(&rb[..len])? as char);
        adv = len + 1;
      }
    } else if !STRICT {
      let max = rb.len().min(8);
      let mut k = 0;
      while k < max && rb[k] != b';' {
        k += 1;
      }
      if k < max
        && let Some(c) = decode_named_entity(&rb[..k])
      {
        out.push(c as char);
        adv = k + 1;
      }
    }
    if adv > 0 {
      pos += adv
    } else {
      out.push('&')
    }
    let Some(i) = find_next_amp(&sb[pos..]) else {
      out.push_str(&s[pos..]);
      break;
    };
    if i > 0 {
      out.push_str(&s[pos..pos + i]);
    }
    pos += i + 1;
  }
  Some(Cow::Owned(out))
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
    Some(&b) if b.is_ascii_whitespace() || b == b'/' => memchr(b'>', after.as_bytes()).map_or(CloseTagScan::NoGt, |pos| CloseTagScan::Matched(tag.len() + 3 + pos)),
    _ => CloseTagScan::NoMatch,
  }
}
/// Finds the first `</tag([ \t\r\n\f/][^>]*)?>` closing tag in `src`, returning `(start_offset, end_offset)`.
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
fn scan_html_data<const SKIP_TEMPLATE: bool, const VISIT_FOREIGN_AND_NOSCRIPT: bool, T>(src: &str, mut on_tag: impl FnMut(bool, &str, usize, usize, usize, bool) -> Option<T>) -> Option<T> {
  let (b, mut i, mut ctx) = (src.as_bytes(), 0usize, Html5Scanner::default());
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let pos = i + rel;
    let is_open = match b.get(pos + 1).copied() {
      Some(b'/') if b.get(pos + 2).is_some_and(u8::is_ascii_alphabetic) => false,
      Some(b'/') => {
        i = pos + 3 + memchr(b'>', &b[pos + 2..])?;
        continue;
      }
      Some(b'!' | b'?') => {
        i = pos + scan_markup_decl_in(&src[pos..], ctx.in_foreign())?;
        continue;
      }
      Some(c) if c.is_ascii_alphabetic() => true,
      _ => {
        i = pos + 1;
        continue;
      }
    };
    let name_start = pos + 1 + usize::from(!is_open);
    let attr_start = name_start + html_tag_name_len(&src[name_start..]);
    let tag = &src[name_start..attr_start];
    if !is_open {
      let after = match scan_tag_open_with(&src[attr_start..], None) {
        Ok((_, rest, _)) => src.len() - rest.len(),
        Err(TagOpenError::UnclosedQuote(_)) => attr_start + memchr(b'>', &b[attr_start..])? + 1,
        Err(_) => return None,
      };
      if !ctx.apply_close_tag::<false>(tag.as_bytes())
        && ctx.foreign_raw.is_empty()
        && !ctx.in_foreign()
        && (!SKIP_TEMPLATE || ctx.tmpl_ns.is_empty())
        && let Some(hit) = on_tag(false, tag, pos, attr_start, after - 1, false)
      {
        return Some(hit);
      }
      i = after;
      continue;
    }
    let (attrs, rest, sc) = scan_tag_open_with(&src[attr_start..], None).ok()?;
    let after = src.len() - rest.len();
    if ctx.in_foreign() {
      let pending = ctx.ns.hit(true, tag.as_bytes());
      let attr_hit = match_foreign_attrs(pending, attrs);
      let was_foreign_raw = !ctx.foreign_raw.is_empty();
      let broke_out = ctx.apply_foreign_open::<VISIT_FOREIGN_AND_NOSCRIPT>(tag.as_bytes(), pending, sc, attr_hit);
      if !broke_out {
        if VISIT_FOREIGN_AND_NOSCRIPT
          && !was_foreign_raw
          && (!SKIP_TEMPLATE || ctx.tmpl_ns.is_empty())
          && let Some(hit) = on_tag(true, tag, pos, attr_start, attr_start + attrs.len(), sc)
        {
          return Some(hit);
        }
        i = after;
        continue;
      }
    }
    let pending = ctx.ns.hit(true, tag.as_bytes());
    if matches!(pending, TagPending::OpenNs(2 | 3)) && !sc {
      ctx.ns.apply_ns_pending(pending, false, false);
      i = after;
      continue;
    }
    if (!SKIP_TEMPLATE || ctx.tmpl_ns.is_empty())
      && let Some(hit) = on_tag(true, tag, pos, attr_start, attr_start + attrs.len(), sc)
    {
      return Some(hit);
    }
    i = after;
    match pending {
      TagPending::OpenRaw("plaintext") => return None,
      TagPending::OpenRaw("noscript") if VISIT_FOREIGN_AND_NOSCRIPT => {}
      TagPending::OpenRaw(_) => i += find_raw_tag_close(&src[after..], tag)?.1,
      TagPending::OpenTemplate => ctx.tmpl_ns.push((ctx.ns.len, ctx.ns.overflow)),
      TagPending::OpenNs(_) => ctx.ns.apply_ns_pending(pending, sc, false),
      _ => {}
    }
  }
  None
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
fn find_doc_markers_inner(s: &str, want_head: bool, want_html: bool, want_body: bool, fallback_doctype: bool) -> (Option<usize>, Option<Span>, Option<Span>) {
  let (mut head_close, mut html_span, mut body_span) = (None, None, None);
  if want_head || want_html || want_body {
    let _ = scan_html_data::<true, false, _>(s, |is_open, tag, pos, attr_start, attr_end, _| {
      let flags = TagFlags::classify(tag);
      if is_open && flags.has(TagFlags::BODY) {
        body_span = body_span.or_else(|| want_body.then_some((attr_start, attr_end)));
        return Some(());
      } else if is_open && want_html && flags.has(TagFlags::HTML) {
        html_span.get_or_insert((attr_start, attr_end));
      } else if !is_open && want_head && flags.has(TagFlags::HEAD) {
        head_close.get_or_insert(pos);
      }
      ((!want_head || head_close.is_some()) && (!want_html || html_span.is_some()) && (!want_body || body_span.is_some())).then_some(())
    });
  }
  (if fallback_doctype && want_head { Some(head_close.unwrap_or_else(|| find_doctype_end(s))) } else { head_close }, html_span, body_span)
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
  let _ = scan_html_data::<false, true, _>(src, |is_open, tag, _pos, attr_start, attr_end, sc| {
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
      Ok(Some(a)) if f(a.name, a.val.map(|(_, _, vs, ve)| &s[vs..ve])) => return true,
      Ok(Some(a)) => pos = a.next,
      Ok(None) => pos += 1,
      Err(_) => break,
    }
  }
  false
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtmlAttr<'a> {
  pub name: &'a str,
  pub after_name: usize,
  pub val: Option<(usize, Option<char>, usize, usize)>,
  pub next: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrScanError {
  MissingValue(usize),
  UnclosedQuote(usize),
  UnquotedQuote(usize),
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
        return Ok(Some(HtmlAttr { name, after_name, val: Some((val_start, Some(qb as char), val_start + 1, cur)), next: cur + 1 }));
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
  Ok(Some(HtmlAttr { name, after_name, val: Some((val_start, None, val_start, cur)), next: cur }))
}
const SCAN_BUF_CAP: usize = 16;
const SCAN_LOOKAHEAD: usize = SCAN_BUF_CAP + 1;
#[derive(Default, Clone, Copy)]
struct TagAttrTrack {
  buf: [u8; 24],
  len: u8,
  capture_val: bool,
  encoding_seen: bool,
  matched: bool,
  ent_buf: [u8; 16],
  ent_len: u8,
}
impl TagAttrTrack {
  fn push_raw_byte(&mut self, c: u8, cap: usize) {
    if (self.len as usize) < cap {
      self.buf[self.len as usize] = c.to_ascii_lowercase();
      self.len += 1;
    } else {
      self.len = u8::MAX;
    }
  }
  fn push_raw_bytes(&mut self, bytes: &[u8]) {
    for &b in bytes {
      self.push_raw_byte(b, 24);
    }
  }
  fn push_name_byte(&mut self, c: u8) {
    self.push_raw_byte(c, 10);
  }
  fn push_val_byte(&mut self, c: u8) {
    if self.ent_len == 0 {
      if c == b'&' {
        self.ent_buf[0] = b'&';
        self.ent_len = 1;
      } else {
        self.push_raw_byte(c, 24);
      }
      return;
    }
    if c == b'&' {
      self.flush_entity();
      self.ent_buf[0] = b'&';
      self.ent_len = 1;
      return;
    }
    let len = self.ent_len as usize;
    if len >= 2 && self.ent_buf[1] == b'#' && c == b'0' {
      let digits_start = 2 + usize::from(matches!(self.ent_buf.get(2), Some(b'x' | b'X')));
      if len > digits_start && self.ent_buf[digits_start..len].iter().all(|&b| b == b'0') {
        return;
      }
    }
    if len < self.ent_buf.len() {
      self.ent_buf[len] = c;
      self.ent_len += 1;
      if c == b';' || (!c.is_ascii_alphanumeric() && !(len == 1 && c == b'#')) {
        self.flush_entity();
      }
    } else {
      self.flush_entity();
      self.push_raw_byte(c, 24);
    }
  }
  fn flush_entity(&mut self) {
    let n = std::mem::take(&mut self.ent_len) as usize;
    if n == 0 {
      return;
    }
    let tmp = self.ent_buf;
    if let Ok(s) = std::str::from_utf8(&tmp[..n]) {
      for c in decode_entities(s).chars() {
        self.push_raw_byte(if c.is_ascii() { c as u8 } else { 0xFF }, 24);
      }
    } else {
      self.push_raw_bytes(&tmp[..n]);
    }
  }
  fn finish(&mut self, pending: TagPending) {
    if self.capture_val {
      self.flush_entity();
    }
    let tok = (self.len != 0 && self.len != u8::MAX).then_some(&self.buf[..self.len as usize]);
    if self.capture_val {
      self.matched |= tok.is_some_and(is_html_annotation_encoding);
      self.capture_val = false;
    } else if let Some(name) = tok {
      match pending {
        TagPending::ForeignFont if is_foreign_font_breakout_attr(name) => self.matched = true,
        TagPending::MathAnnotationXml if !self.encoding_seen && name == b"encoding" => (self.encoding_seen, self.capture_val) = (true, true),
        _ => {}
      }
    }
    self.len = 0;
  }
}
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
  #[default]
  Data,
  Tag(u8, u8, TagPending),
  Comment((u8, u8)),
  BogusDecl,
  Cdata(u8),
}
#[derive(Clone, Copy)]
enum ClassifyKind {
  CloseTemplate,
  Tag(TagPending),
  ScriptEsc(u8),
  Comment,
  Cdata,
  BogusDecl,
  GenericTag,
}
#[derive(Clone, Copy)]
enum Classify {
  None,
  Partial,
  Hit(ClassifyKind, usize),
}
fn scan_tag_unquoted_tracked(b: &[u8], i: usize, st: &mut u8, pending: TagPending, t: &mut TagAttrTrack) -> TagScanStop {
  for (p, &c) in b.iter().enumerate().skip(i) {
    let prev = *st;
    *st = match c {
      b'>' => return TagScanStop::Gt(p, prev == 6),
      b'"' | b'\'' if prev == 4 => return TagScanStop::Quote(p, c),
      b'/' if prev <= 3 || prev == 6 => 6,
      _ => step_tag_attr_state(prev, c),
    };
    if (prev == 2 && *st != 2) || (prev == 5 && *st != 5) {
      t.finish(pending);
    } else if prev == 3 && !matches!(*st, 3 | 4) {
      t.capture_val = false;
    }
    if *st == 2 {
      t.push_name_byte(c);
    } else if *st == 5 && t.capture_val {
      t.push_val_byte(c);
    }
    if c == b'<' {
      return TagScanStop::Lt(p);
    }
  }
  TagScanStop::Eof
}
#[derive(Default)]
pub(crate) struct Html5Scanner {
  ns: NsStack,
  raw_tag: Option<&'static str>,
  script_esc: u8,
  mode: ScanMode,
  attr_track: TagAttrTrack,
  tmpl_ns: Vec<(u8, usize)>,
  foreign_tmpl: Vec<(u8, usize)>,
  foreign_raw: Vec<(&'static str, u8, usize)>,
  noscript_depth: usize,
  raw_elem_depth: usize,
  escaped_plaintext: bool,
  buf: [u8; SCAN_BUF_CAP],
  buf_len: u8,
}
impl Html5Scanner {
  #[inline(always)]
  pub(crate) fn reset(&mut self) {
    self.ns.reset();
    self.raw_tag = None;
    self.script_esc = 0;
    self.mode = ScanMode::Data;
    self.tmpl_ns.clear();
    self.foreign_tmpl.clear();
    self.foreign_raw.clear();
    self.noscript_depth = 0;
    self.raw_elem_depth = 0;
    self.escaped_plaintext = false;
    self.buf_len = 0;
  }
  #[inline(always)]
  pub(crate) fn in_foreign(&self) -> bool {
    self.ns.in_foreign()
  }
  #[inline(always)]
  pub(crate) fn is_html_data(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && !self.in_foreign()
  }
  #[inline(always)]
  pub(crate) fn is_root_data(&self) -> bool {
    self.buf_len == 0 && self.mode == ScanMode::Data && self.raw_tag.is_none() && self.raw_elem_depth == 0 && self.ns.is_root()
  }
  #[inline(always)]
  pub(crate) fn has_pending_buf(&self) -> bool {
    self.buf_len != 0
  }
  #[inline(always)]
  pub(crate) fn suppresses_nonce(&self) -> bool {
    self.mode != ScanMode::Data || self.raw_tag.is_some() || self.raw_elem_depth > 0 || !self.foreign_raw.is_empty() || self.escaped_plaintext
  }
  #[inline(always)]
  pub(crate) fn blocks_slot_markers(&self) -> bool {
    self.suppresses_nonce() || self.noscript_depth > 0
  }
  #[inline]
  fn prune_foreign(&mut self) {
    let cur = (self.ns.len, self.ns.overflow);
    while self.foreign_tmpl.last().is_some_and(|&top| top > cur) {
      self.foreign_tmpl.pop();
    }
    if !self.ns.in_foreign() {
      self.foreign_raw.clear();
    } else {
      while self.foreign_raw.last().is_some_and(|&(_, l, o)| (l, o) > cur) {
        self.foreign_raw.pop();
      }
    }
  }
  fn apply_foreign_open<const TRACK_FOREIGN_RAW: bool>(&mut self, tag: &[u8], pending: TagPending, self_closing: bool, attr_hit: bool) -> bool {
    let is_breakout = pending == TagPending::BreakoutForeign || (pending == TagPending::ForeignFont && attr_hit);
    if !self.foreign_raw.is_empty() {
      if is_breakout {
        self.ns.apply_ns_pending(pending, self_closing, attr_hit);
        self.prune_foreign();
        return true;
      }
      if !self_closing {
        if matches!(pending, TagPending::OpenNs(f) if f <= 3) {
          self.ns.apply_ns_pending(pending, false, false);
        } else if tag.eq_ignore_ascii_case(b"template") {
          self.foreign_tmpl.push((self.ns.len, self.ns.overflow));
        } else if TRACK_FOREIGN_RAW && tag.eq_ignore_ascii_case(b"script") {
          self.foreign_raw.push(("script", self.ns.len, self.ns.overflow));
        } else if TRACK_FOREIGN_RAW && tag.eq_ignore_ascii_case(b"style") {
          self.foreign_raw.push(("style", self.ns.len, self.ns.overflow));
        }
      }
      return false;
    }
    self.ns.apply_ns_pending(pending, self_closing, attr_hit);
    self.prune_foreign();
    if is_breakout {
      return true;
    }
    if !self_closing && self.ns.in_foreign() {
      if tag.eq_ignore_ascii_case(b"template") {
        self.foreign_tmpl.push((self.ns.len, self.ns.overflow));
      } else if TRACK_FOREIGN_RAW && tag.eq_ignore_ascii_case(b"script") {
        self.foreign_raw.push(("script", self.ns.len, self.ns.overflow));
      } else if TRACK_FOREIGN_RAW && tag.eq_ignore_ascii_case(b"style") {
        self.foreign_raw.push(("style", self.ns.len, self.ns.overflow));
      }
    }
    false
  }
  fn apply_close_tag<const TRACK_NOSCRIPT: bool>(&mut self, tag: &[u8]) -> bool {
    if !self.foreign_raw.is_empty()
      && let Some(idx) = self.foreign_raw.iter().rposition(|&(rt, _, _)| tag.eq_ignore_ascii_case(rt.as_bytes()))
    {
      self.foreign_raw.truncate(idx);
      return true;
    }
    if tag.eq_ignore_ascii_case(b"template") {
      if self.ns.in_foreign() && self.foreign_tmpl.last().is_some_and(|&(l, o)| (l, o) <= (self.ns.len, self.ns.overflow)) {
        self.foreign_tmpl.pop();
      } else if let Some((len, ov)) = self.tmpl_ns.pop() {
        (self.ns.len, self.ns.overflow) = (self.ns.len.min(len), self.ns.overflow.min(ov));
        self.prune_foreign();
      }
      return true;
    }
    let pending = self.ns.hit(false, tag);
    if pending != TagPending::None {
      self.ns.apply_ns_pending(pending, false, false);
      self.prune_foreign();
      return true;
    }
    if TRACK_NOSCRIPT && !self.ns.in_foreign() && tag.eq_ignore_ascii_case(b"noscript") {
      self.noscript_depth = self.noscript_depth.saturating_sub(1);
      return true;
    }
    false
  }
  #[inline]
  pub(crate) fn feed_raw(&mut self, s: &str) {
    self.feed_str::<false>(s, None);
  }
  #[cold]
  #[inline(never)]
  pub(crate) fn resolve_pending_before_lt(&mut self) {
    if self.buf_len == 0 {
      return;
    }
    let old = self.buf_len as usize;
    let mut tmp = [0u8; SCAN_LOOKAHEAD];
    tmp[..old].copy_from_slice(&self.buf[..old]);
    tmp[old] = b'<';
    let _ = self.scan_cand::<false>(&tmp[..old + 1], old, None);
    self.buf_len = 0;
  }
  #[inline(always)]
  pub(crate) fn check_foreign_breakout(&mut self, tag: &str, attrs: &[(Cow<'static, str>, Cow<'static, str>)]) {
    if self.buf_len != 0 {
      self.resolve_pending_before_lt();
    }
    if self.mode == ScanMode::Data && self.raw_tag.is_none() && self.ns.in_foreign() {
      let pending = self.ns.hit(true, tag.as_bytes());
      let is_breakout = pending == TagPending::BreakoutForeign || (pending == TagPending::ForeignFont && attrs.iter().any(|(k, _)| is_foreign_font_breakout_attr(k.as_bytes())));
      if is_breakout {
        self.ns.apply_ns_pending(pending, false, true);
        self.prune_foreign();
      }
    }
  }
  #[inline(always)]
  pub(crate) fn on_open_element(&mut self, tag: &str, flags: TagFlags, attrs: &[(Cow<'static, str>, Cow<'static, str>)], skip_close: bool) {
    if self.is_root_data() && !flags.has(TagFlags::SPECIAL_TMPL) {
      return;
    }
    self.on_open_element_slow(tag, flags, attrs, skip_close);
  }
  #[cold]
  #[inline(never)]
  fn on_open_element_slow(&mut self, tag: &str, flags: TagFlags, attrs: &[(Cow<'static, str>, Cow<'static, str>)], skip_close: bool) {
    if self.buf_len != 0 {
      self.resolve_pending_before_lt();
    }
    if self.mode != ScanMode::Data {
      self.feed_raw("<");
      self.feed_raw(tag);
      self.feed_raw(">");
      return;
    }
    if let Some(rt) = self.raw_tag {
      if !skip_close && flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT) {
        self.raw_elem_depth += 1;
      }
      if rt == "script" && self.script_esc > 0 {
        self.feed_raw("<");
        self.feed_raw(tag);
        self.feed_raw(">");
      }
      return;
    }
    if self.raw_elem_depth > 0 {
      if !skip_close && flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT) {
        self.raw_elem_depth += 1;
      }
      return;
    }
    if self.ns.in_foreign() {
      let pending = self.ns.hit(true, tag.as_bytes());
      let attr_hit = match pending {
        TagPending::ForeignFont => attrs.iter().any(|(k, _)| is_foreign_font_breakout_attr(k.as_bytes())),
        TagPending::MathAnnotationXml => attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("encoding")).is_some_and(|(_, v)| is_html_annotation_encoding(v.as_bytes())),
        _ => false,
      };
      if !self.apply_foreign_open::<true>(tag.as_bytes(), pending, false, attr_hit) {
        return;
      }
    }
    if flags.has(TagFlags::PLAINTEXT) {
      (self.raw_tag, self.script_esc) = (Some("plaintext"), 0);
      return;
    }
    if skip_close {
      return;
    }
    if flags.has(TagFlags::NOSCRIPT) {
      self.noscript_depth += 1;
      return;
    }
    let pending = self.ns.hit(true, tag.as_bytes());
    match pending {
      TagPending::OpenRaw(rt) => {
        (self.raw_tag, self.script_esc) = (Some(rt), 0);
        self.raw_elem_depth += 1;
      }
      TagPending::OpenTemplate => self.tmpl_ns.push((self.ns.len, self.ns.overflow)),
      TagPending::OpenNs(_) => self.ns.apply_ns_pending(pending, false, false),
      _ => {}
    }
  }
  #[inline(always)]
  pub(crate) fn on_close_element(&mut self, tag: &str, flags: TagFlags) {
    if self.is_root_data() && self.raw_elem_depth == 0 && !flags.has(TagFlags::SPECIAL_TMPL) {
      return;
    }
    self.on_close_element_slow(tag, flags);
  }
  #[cold]
  #[inline(never)]
  fn on_close_element_slow(&mut self, tag: &str, flags: TagFlags) {
    if self.buf_len != 0 {
      self.resolve_pending_before_lt();
    }
    if self.mode != ScanMode::Data {
      self.feed_raw("</");
      self.feed_raw(tag);
      self.feed_raw(">");
      return;
    }
    if self.raw_elem_depth > 0 && flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT) {
      self.raw_elem_depth -= 1;
    }
    if let Some(rt) = self.raw_tag {
      if rt == "plaintext" {
        return;
      }
      if rt == "script" && self.script_esc > 0 {
        self.feed_raw("</");
        self.feed_raw(tag);
        self.feed_raw(">");
      } else if tag.eq_ignore_ascii_case(rt) {
        (self.raw_tag, self.script_esc) = (None, 0);
      }
      return;
    }
    if self.raw_elem_depth > 0 {
      return;
    }
    let _ = self.apply_close_tag::<true>(tag.as_bytes());
  }
  fn scan_lt<const ESCAPE_TMPL: bool>(&mut self, s: &str, pos: usize, out: Option<&mut String>) -> Option<usize> {
    self.scan_cand::<ESCAPE_TMPL>(&s.as_bytes()[pos..s.len().min(pos + SCAN_LOOKAHEAD)], 0, out).map(|adv| pos + adv)
  }
  #[cold]
  #[inline(never)]
  fn flush_non_empty(&mut self, out: Option<&mut String>) {
    let (buf, n) = (self.buf, self.buf_len as usize);
    self.buf_len = 0;
    if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc > 0 {
      step_script_esc_u8(&mut self.script_esc, &buf[..n]);
    }
    if let Some(out) = out {
      let text = String::from_utf8_lossy(&buf[..n]);
      if let Some(rest) = text.strip_prefix('<') { out.extend(["&lt;", rest]) } else { out.push_str(&text) }
    }
  }
  fn finish_template(&mut self, out: &mut String) {
    if self.buf_len != 0 {
      self.flush_non_empty(Some(out));
    }
    match std::mem::take(&mut self.mode) {
      ScanMode::Data => {}
      ScanMode::Tag(st, q, p) => {
        if q != 0 {
          out.push(q as char);
        }
        out.push('>');
        self.finish_tag::<true>(p, st == 6 && q == 0);
      }
      ScanMode::Comment((_, d)) => out.push_str(["-->", "->", ">"][d.min(2) as usize]),
      ScanMode::BogusDecl => out.push('>'),
      ScanMode::Cdata(cd) => out.push_str(["]]>", "]>", ">"][cd.min(2) as usize]),
    }
    match self.raw_tag.take() {
      Some("script") => {
        out.push_str(if self.script_esc >= 6 { "</script></script>" } else { "</script>" });
        self.script_esc = 0;
      }
      Some("plaintext") | None => {}
      Some(rt) => out.extend(["</", rt, ">"]),
    }
    if self.noscript_depth > 0 {
      out.push_str("</noscript>");
    }
    let depth = self.tmpl_ns.len();
    (0..depth).for_each(|_| out.push_str("</template>"));
    self.reset();
  }
  #[inline]
  fn classify<const ESCAPE_TMPL: bool>(&self, cand: &[u8]) -> Classify {
    if cand.len() < 2 {
      return Classify::Partial;
    }
    let (c1, mut partial) = (cand[1], false);
    let mut check = |pre: &[u8], name: &[u8], exact: bool, kind: ClassifyKind| {
      let (total, n) = (pre.len() + name.len(), cand.len().min(pre.len() + name.len()));
      let p = n.min(pre.len());
      if cand[..p] != pre[..p] || (!exact && !cand[p..n].eq_ignore_ascii_case(&name[..n - p])) {
        return None;
      }
      if cand.len() < total || (!exact && cand.len() == total) {
        partial = true;
        return None;
      }
      (exact || is_boundary_byte(cand[total])).then_some(Classify::Hit(kind, total))
    };
    if ESCAPE_TMPL
      && c1 == b'/'
      && let Some(m) = check(b"</", b"template", false, ClassifyKind::CloseTemplate)
    {
      return m;
    }
    if self.mode != ScanMode::Data {
      return if partial { Classify::Partial } else { Classify::None };
    }
    if let Some(rt) = self.raw_tag {
      let m = match rt {
        "script" if self.script_esc == 0 => check(b"<!--", b"", true, ClassifyKind::Comment).or_else(|| check(b"</", b"script", false, ClassifyKind::Tag(TagPending::CloseRaw))),
        "script" if self.script_esc < 6 => check(b"</", b"script", false, ClassifyKind::Tag(TagPending::CloseRaw)).or_else(|| check(b"<", b"script", false, ClassifyKind::ScriptEsc(6))),
        "script" => check(b"</", b"script", false, ClassifyKind::ScriptEsc(3)),
        "plaintext" => None,
        _ => check(b"</", rt.as_bytes(), false, ClassifyKind::Tag(TagPending::CloseRaw)),
      };
      return m.unwrap_or(if partial { Classify::Partial } else { Classify::None });
    }
    if c1 == b'!'
      && let Some(m) = check(b"<!--", b"", true, ClassifyKind::Comment).or_else(|| self.in_foreign().then(|| check(b"<![CDATA[", b"", true, ClassifyKind::Cdata)).flatten())
    {
      return m;
    }
    if partial {
      return Classify::Partial;
    }
    let (is_open, start) = match c1 {
      b'/' => match cand.get(2).copied() {
        Some(b) if b.is_ascii_alphabetic() => (false, 2),
        Some(_) => return Classify::Hit(ClassifyKind::BogusDecl, 2),
        None => return Classify::Partial,
      },
      b'!' | b'?' => return Classify::Hit(ClassifyKind::BogusDecl, 2),
      b if b.is_ascii_alphabetic() => (true, 1),
      _ => return Classify::None,
    };
    let end = start + cand[start..].iter().take_while(|&&c| !is_boundary_byte(c)).count();
    let complete = end < cand.len();
    if complete || cand.len() < SCAN_LOOKAHEAD {
      let tag = &cand[start..end];
      let chk = |t: &[u8], p: TagPending| match complete {
        true if tag.eq_ignore_ascii_case(t) => TagMatch::Hit(p),
        false if tag.len() <= t.len() && t[..tag.len()].eq_ignore_ascii_case(tag) => TagMatch::Partial,
        _ => TagMatch::None,
      };
      let extra = if !is_open {
        let fr = if !self.foreign_raw.is_empty() { chk(b"script", TagPending::CloseForeignRaw("script")).or_else(|| chk(b"style", TagPending::CloseForeignRaw("style"))) } else { TagMatch::None };
        fr.or_else(|| if !ESCAPE_TMPL { chk(b"template", TagPending::CloseTemplate) } else { TagMatch::None })
          .or_else(|| if !self.in_foreign() { chk(b"noscript", TagPending::CloseNoscript) } else { TagMatch::None })
      } else if self.in_foreign() {
        (if !ESCAPE_TMPL { chk(b"template", TagPending::OpenTemplate) } else { TagMatch::None })
          .or_else(|| chk(b"script", TagPending::OpenForeignRaw("script")))
          .or_else(|| chk(b"style", TagPending::OpenForeignRaw("style")))
      } else {
        TagMatch::None
      };
      match extra {
        TagMatch::Hit(pending) => return Classify::Hit(ClassifyKind::Tag(pending), end),
        TagMatch::Partial => return Classify::Partial,
        TagMatch::None => {}
      }
      match self.ns.classify_tag(is_open, tag, complete) {
        TagMatch::Hit(TagPending::OpenRaw("noscript")) => return Classify::Hit(ClassifyKind::Tag(TagPending::OpenNoscript), end),
        TagMatch::Hit(pending) => return Classify::Hit(ClassifyKind::Tag(pending), end),
        TagMatch::Partial => return Classify::Partial,
        TagMatch::None => {}
      }
    }
    Classify::Hit(ClassifyKind::GenericTag, 2)
  }
  fn finish_tag<const ESCAPE_TMPL: bool>(&mut self, pending: TagPending, self_closing: bool) {
    self.mode = ScanMode::Data;
    match pending {
      TagPending::OpenTemplate => {
        if !ESCAPE_TMPL && self.ns.in_foreign() {
          if !self_closing {
            self.foreign_tmpl.push((self.ns.len, self.ns.overflow));
          }
        } else if !ESCAPE_TMPL || self.noscript_depth == 0 {
          self.tmpl_ns.push((self.ns.len, self.ns.overflow));
        }
      }
      TagPending::CloseTemplate => {
        let _ = self.apply_close_tag::<true>(b"template");
      }
      TagPending::OpenRaw(rt) => {
        if rt == "noscript" {
          self.noscript_depth += 1;
        } else {
          (self.raw_tag, self.script_esc) = (Some(rt), 0);
        }
      }
      TagPending::CloseRaw => (self.raw_tag, self.script_esc) = (None, 0),
      TagPending::OpenNoscript => self.noscript_depth += 1,
      TagPending::CloseNoscript => self.noscript_depth = self.noscript_depth.saturating_sub(1),
      TagPending::OpenForeignRaw(rt) => {
        if !self_closing && self.ns.in_foreign() {
          self.foreign_raw.push((rt, self.ns.len, self.ns.overflow));
        }
      }
      TagPending::CloseForeignRaw(rt) => {
        let _ = self.apply_close_tag::<true>(rt.as_bytes());
      }
      TagPending::OpenNs(frame) if !self.foreign_raw.is_empty() && self.ns.in_foreign() => {
        if !self_closing && frame <= 3 {
          self.ns.apply_ns_pending(TagPending::OpenNs(frame), false, false);
        }
      }
      p => {
        let attr_matched = matches!(p, TagPending::ForeignFont | TagPending::MathAnnotationXml) && {
          self.attr_track.finish(p);
          self.attr_track.matched
        };
        if !self.foreign_raw.is_empty() && p == TagPending::MathAnnotationXml {
          return;
        }
        self.ns.apply_ns_pending(p, self_closing, attr_matched);
        self.prune_foreign();
      }
    }
  }
  fn scan_cand<const ESCAPE_TMPL: bool>(&mut self, cand: &[u8], old: usize, out: Option<&mut String>) -> Option<usize> {
    let (kind, len) = match self.classify::<ESCAPE_TMPL>(cand) {
      Classify::Partial => {
        self.buf[..cand.len()].copy_from_slice(cand);
        self.buf_len = cand.len() as u8;
        return None;
      }
      Classify::None => {
        let lit = if old > 0 { &cand[..old] } else { b"<" };
        if let Some(out) = out {
          out.push_str(&String::from_utf8_lossy(lit));
        }
        self.buf_len = 0;
        if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc > 0 {
          step_script_esc_u8(&mut self.script_esc, lit);
        }
        return Some(usize::from(old == 0));
      }
      Classify::Hit(kind, n) => (kind, n),
    };
    self.buf_len = 0;
    let is_escaped_plaintext = ESCAPE_TMPL && matches!(kind, ClassifyKind::Tag(TagPending::OpenRaw("plaintext")));
    let escaped = is_escaped_plaintext || (ESCAPE_TMPL && matches!(kind, ClassifyKind::CloseTemplate) && !(self.is_html_data() && self.noscript_depth == 0 && !self.tmpl_ns.is_empty()));
    if is_escaped_plaintext {
      self.escaped_plaintext = true;
    }
    if escaped {
      if let Some(out) = out {
        let tok = String::from_utf8_lossy(&cand[..len.max(old)]);
        out.extend(["&lt;", &tok[1..]]);
      }
    } else {
      if let Some(out) = out {
        out.push_str(&String::from_utf8_lossy(&cand[..len.max(old)]));
      }
      match kind {
        ClassifyKind::CloseTemplate => {
          self.tmpl_ns.pop();
          self.mode = ScanMode::Tag(1, 0, TagPending::None);
        }
        ClassifyKind::Tag(p) => {
          if matches!(p, TagPending::ForeignFont | TagPending::MathAnnotationXml) {
            self.attr_track = TagAttrTrack::default();
          }
          self.mode = ScanMode::Tag(1, 0, p);
        }
        ClassifyKind::ScriptEsc(v) => self.script_esc = v,
        ClassifyKind::Comment if self.raw_tag == Some("script") => self.script_esc = 1,
        ClassifyKind::Comment => self.mode = ScanMode::Comment((0, 0)),
        ClassifyKind::Cdata => self.mode = ScanMode::Cdata(0),
        ClassifyKind::BogusDecl => self.mode = ScanMode::BogusDecl,
        ClassifyKind::GenericTag => self.mode = ScanMode::Tag(0, 0, TagPending::None),
      }
    }
    Some(len.saturating_sub(old))
  }
  fn step_delim<const ESCAPE_TMPL: bool>(&mut self, s: &str, i: usize, delim: u8, mut out: Option<&mut String>) -> Option<usize> {
    let b = s.as_bytes();
    let res = if ESCAPE_TMPL || (self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc > 0) {
      memchr2(b'<', delim, &b[i..]).map(|rel| (i + rel, b[i + rel] == delim))
    } else {
      memchr(delim, &b[i..]).map(|rel| (i + rel, true))
    };
    let end = res.map_or(b.len(), |(pos, _)| pos);
    if let Some(o) = out.as_deref_mut() {
      o.push_str(&s[i..end]);
    }
    let seg = &b[i..end];
    match &mut self.mode {
      ScanMode::Data => step_script_esc_u8(&mut self.script_esc, seg),
      ScanMode::Comment(st) => step_comment(st, seg),
      ScanMode::Cdata(cd) => {
        let (tail, reset) = tail_window(seg, 2);
        *cd = tail.iter().fold(if reset { 0 } else { *cd }, |st, &c| if c == b']' { (st + 1).min(2) } else { 0 });
      }
      ScanMode::Tag(_, q, _) if *q != 0 && self.attr_track.capture_val => seg.iter().for_each(|&c| self.attr_track.push_val_byte(c)),
      ScanMode::Tag(..) | ScanMode::BogusDecl => {}
    }
    let (pos, hit) = res?;
    if hit {
      if let Some(o) = out {
        o.push(delim as char);
      }
      match self.mode {
        ScanMode::Data => gt_script_esc_u8(&mut self.script_esc),
        ScanMode::Tag(_, _, p) => {
          if self.attr_track.capture_val {
            self.attr_track.finish(p);
          }
          self.mode = ScanMode::Tag(1, 0, p);
        }
        ScanMode::Comment((a, d)) => self.mode = if a < 2 || d >= 2 { ScanMode::Data } else { ScanMode::Comment((2, 0)) },
        ScanMode::BogusDecl => self.mode = ScanMode::Data,
        ScanMode::Cdata(cd) => self.mode = if cd >= 2 { ScanMode::Data } else { ScanMode::Cdata(0) },
      }
      Some(pos + 1)
    } else {
      match &mut self.mode {
        ScanMode::Comment(st) => *st = (2, 0),
        ScanMode::Cdata(cd) => *cd = 0,
        ScanMode::Tag(_, q, _) if *q != 0 && self.attr_track.capture_val => self.attr_track.push_val_byte(b'<'),
        _ => {}
      }
      self.scan_lt::<ESCAPE_TMPL>(s, pos, out)
    }
  }
  fn feed_str<const ESCAPE_TMPL: bool>(&mut self, s: &str, mut out: Option<&mut String>) {
    let b = s.as_bytes();
    if b.is_empty() {
      return;
    }
    if let Some(o) = out.as_deref_mut() {
      o.reserve(b.len());
    }
    let mut i = 0usize;
    if self.buf_len > 0 {
      let (old, take) = (self.buf_len as usize, (SCAN_LOOKAHEAD - self.buf_len as usize).min(b.len()));
      let mut tmp = [0u8; SCAN_LOOKAHEAD];
      tmp[..old].copy_from_slice(&self.buf[..old]);
      tmp[old..old + take].copy_from_slice(&b[..take]);
      let Some(adv) = self.scan_cand::<ESCAPE_TMPL>(&tmp[..old + take], old, out.as_deref_mut()) else { return };
      i = adv;
    }
    let mut copy_start = i;
    while i < b.len() {
      match self.mode {
        ScanMode::Data if self.raw_tag != Some("script") || self.script_esc == 0 => {
          let Some(rel) = memchr(b'<', &b[i..]) else {
            if let Some(o) = out {
              o.push_str(&s[copy_start..]);
            }
            return;
          };
          let pos = i + rel;
          if self.raw_tag.is_none() && self.ns.is_root() && pos + 2 < b.len() {
            let (b1, b2) = (b[pos + 1], b[pos + 2]);
            if b1 == b'/' && b2 == b'>' {
              i = pos + 3;
              continue;
            }
            if (b1 == b'/' && b2.is_ascii_alphabetic() && (b2 | 0x20) != b't' && (b2 | 0x20) != b'n')
              || (b1.is_ascii_alphabetic()
                && !matches!((b1 | 0x20, b2 | 0x20), (b't', b'e' | b'i') | (b's', b'v' | b't' | b'c') | (b'm', b'a') | (b'x', b'm') | (b'i', b'f') | (b'n', b'o') | (b'p', b'l')))
            {
              let (mut q, q_end) = (pos + 2, (pos + 18).min(b.len()));
              while q < q_end && !matches!(b[q], b'>' | b'<' | b'=') {
                q += 1;
              }
              if q < q_end && b[q] == b'>' {
                i = q + 1;
                continue;
              }
              if let TagScanStop::Gt(gt, _) = scan_tag_unquoted_kernel::<true, false>(b, pos + 2, &mut 0u8) {
                i = gt + 1;
                continue;
              }
            }
          }
          if copy_start < pos
            && let Some(o) = out.as_deref_mut()
          {
            o.push_str(&s[copy_start..pos]);
          }
          let Some(n) = self.scan_lt::<ESCAPE_TMPL>(s, pos, out.as_deref_mut()) else { return };
          (i, copy_start) = (n, n);
        }
        ScanMode::Tag(mut st, 0, p) => {
          match if matches!(p, TagPending::ForeignFont | TagPending::MathAnnotationXml) {
            scan_tag_unquoted_tracked(b, i, &mut st, p, &mut self.attr_track)
          } else {
            scan_tag_unquoted_kernel::<true, false>(b, i, &mut st)
          } {
            TagScanStop::Gt(pos, sc) => {
              if let Some(o) = out.as_deref_mut() {
                o.push_str(&s[i..=pos]);
              }
              self.finish_tag::<ESCAPE_TMPL>(p, sc);
              (i, copy_start) = (pos + 1, pos + 1);
            }
            TagScanStop::Lt(pos) => {
              if let Some(o) = out.as_deref_mut() {
                o.push_str(&s[i..pos]);
              }
              self.mode = ScanMode::Tag(if st == 6 { 1 } else { st }, 0, p);
              if ESCAPE_TMPL {
                let Some(n) = self.scan_lt::<ESCAPE_TMPL>(s, pos, out.as_deref_mut()) else { return };
                (i, copy_start) = (n, n);
              } else {
                (i, copy_start) = (pos + 1, pos + 1);
              }
            }
            TagScanStop::Quote(pos, c) => {
              if let Some(o) = out.as_deref_mut() {
                o.push_str(&s[i..=pos]);
              }
              self.mode = ScanMode::Tag(1, c, p);
              (i, copy_start) = (pos + 1, pos + 1);
            }
            TagScanStop::Eof | TagScanStop::Brace(_) => {
              if let Some(o) = out {
                o.push_str(&s[i..]);
              }
              self.mode = ScanMode::Tag(st, 0, p);
              return;
            }
          }
        }
        mode => {
          let delim = if let ScanMode::Tag(_, q, _) = mode { q } else { b'>' };
          let Some(n) = self.step_delim::<ESCAPE_TMPL>(s, i, delim, out.as_deref_mut()) else { return };
          (i, copy_start) = (n, n);
        }
      }
    }
    if copy_start < b.len()
      && let Some(o) = out
    {
      o.push_str(&s[copy_start..]);
    }
  }
}
#[derive(Default)]
pub(crate) struct TemplateScanState(Html5Scanner);
impl TemplateScanState {
  #[inline]
  pub(crate) fn in_foreign(&self) -> bool {
    self.0.in_foreign()
  }
  #[inline]
  pub(crate) fn is_html_data(&self) -> bool {
    self.0.is_html_data()
  }
  #[inline]
  pub(crate) fn suppresses_nonce(&self) -> bool {
    self.0.suppresses_nonce()
  }
  #[inline]
  pub(crate) fn blocks_slot_markers(&self) -> bool {
    self.0.blocks_slot_markers()
  }
  #[inline(always)]
  pub(crate) fn emit_direct(&mut self, out: &mut String, scratch: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    if self.0.buf_len != 0 {
      self.0.flush_non_empty(Some(out));
    }
    let track_raw_elem = elem.filter(|&(_, flags, _)| flags.has(TagFlags::RAWTEXT_OR_RCDATA) && !flags.has(TagFlags::PLAINTEXT));
    if let Some((_, _, false)) = track_raw_elem {
      self.0.raw_elem_depth = self.0.raw_elem_depth.saturating_sub(1);
    }
    let direct = match elem {
      Some((tag, flags, is_open)) => self.try_direct_element(tag, flags, is_open),
      None if plain_text => self.0.mode == ScanMode::Data && self.0.script_esc == 0,
      None => self.0.mode == ScanMode::Data && self.0.raw_tag.is_none() && self.0.ns.is_root(),
    };
    if direct {
      return write_fn(out, 0);
    }
    scratch.clear();
    if !write_fn(scratch, out.len()) {
      return false;
    }
    let inc_raw = matches!(track_raw_elem, Some((_, _, true))) && (self.0.raw_elem_depth > 0 || !self.0.in_foreign());
    self.push_raw(scratch, out);
    if inc_raw {
      self.0.raw_elem_depth += 1;
    }
    true
  }
  #[inline(always)]
  fn try_direct_element(&mut self, tag: &str, flags: TagFlags, is_open: bool) -> bool {
    if self.0.mode != ScanMode::Data || self.0.raw_tag.is_some() {
      return false;
    }
    if self.0.ns.is_root() {
      if !flags.has(TagFlags::SPECIAL_TMPL) {
        return true;
      }
      if self.0.noscript_depth == 0 && flags.has(TagFlags::TEMPLATE) {
        return if is_open {
          self.0.tmpl_ns.push((0, 0));
          true
        } else {
          self.0.tmpl_ns.pop().is_some()
        };
      }
      return is_open && tag.eq_ignore_ascii_case("svg") && {
        self.0.ns.push(0);
        true
      };
    }
    if !is_open && self.0.ns.in_foreign() && tag.eq_ignore_ascii_case("svg") {
      self.0.ns.pop(0);
      self.0.prune_foreign();
      return true;
    }
    !flags.has(TagFlags::SPECIAL_TMPL) && self.0.ns.classify_tag(is_open, tag.as_bytes(), true) == TagMatch::None
  }
  pub(crate) fn finish(&mut self, out: &mut String) {
    self.0.finish_template(out);
  }
  pub(crate) fn push_raw(&mut self, s: &str, out: &mut String) {
    self.0.feed_str::<true>(s, Some(out));
  }
}
