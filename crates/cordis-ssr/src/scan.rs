use crate::{
  escape::{first_mask_offset, has_zero_byte},
  sanitize::{TagFlags, has_ascii_prefix, is_boundary_byte, is_tag_match},
};
use memchr::{memchr, memchr2, memchr3};
use std::{borrow::Cow, prelude::v1::*};
#[repr(u8)]
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum NsFrame {
  #[default]
  Svg,
  Math,
  MathMglyph,
  MathMalignmark,
  MathAnnotationXml,
  MathMi,
  MathMo,
  MathMn,
  MathMs,
  MathMtext,
  SvgForeignObject,
  SvgDesc,
  SvgTitle,
}
const NS_TAGS: [&[u8]; 13] = [b"svg", b"math", b"mglyph", b"malignmark", b"annotation-xml", b"mi", b"mo", b"mn", b"ms", b"mtext", b"foreignobject", b"desc", b"title"];
const FOREIGN_BREAKOUT_TAGS: &[&[u8]] = &[
  b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
  b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
];
const SVG_IPS: &[NsFrame] = &[NsFrame::SvgForeignObject, NsFrame::SvgDesc, NsFrame::SvgTitle];
const MATH_IPS: &[NsFrame] = &[NsFrame::MathMi, NsFrame::MathMo, NsFrame::MathMn, NsFrame::MathMs, NsFrame::MathMtext];
const NS_STACK_CAP: usize = 64;
impl NsFrame {
  const fn is_foreign(self) -> bool {
    (self as u8) <= Self::MathMalignmark as u8
  }
  const fn is_math_ns(self) -> bool {
    (self as u8) >= Self::Math as u8 && (self as u8) <= Self::MathMtext as u8
  }
  const fn tag_bytes(self) -> &'static [u8] {
    NS_TAGS[self as usize]
  }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum TagPending {
  None,
  OpenTemplate,
  OpenNs(NsFrame),
  CloseNs(NsFrame),
  BreakoutForeign,
  ForeignFont,
  MathAnnotationXml,
  OpenRaw(&'static str),
  CloseRaw,
}
impl TagPending {
  const fn tracks_attrs(self) -> bool {
    matches!(self, Self::ForeignFont | Self::MathAnnotationXml)
  }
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
#[inline]
fn check_tag(cand: &[u8], target: &[u8], complete: bool, pending: TagPending) -> TagMatch {
  if complete {
    if cand.eq_ignore_ascii_case(target) { TagMatch::Hit(pending) } else { TagMatch::None }
  } else if cand.len() <= target.len() && target[..cand.len()].eq_ignore_ascii_case(cand) {
    TagMatch::Partial
  } else {
    TagMatch::None
  }
}
#[inline]
fn first_match<T: Copy>(items: &[T], mut f: impl FnMut(T) -> TagMatch) -> TagMatch {
  items.iter().copied().map(&mut f).find(|&m| m != TagMatch::None).unwrap_or(TagMatch::None)
}
fn is_foreign_breakout_tag(tag: &[u8], complete: bool) -> TagMatch {
  if !complete {
    return if FOREIGN_BREAKOUT_TAGS.iter().any(|&t| tag.len() <= t.len() && t[..tag.len()].eq_ignore_ascii_case(tag)) { TagMatch::Partial } else { TagMatch::None };
  }
  if tag.is_empty() || tag.len() > 10 {
    return TagMatch::None;
  }
  let mut buf = [0u8; 10];
  buf.iter_mut().zip(tag).for_each(|(d, &c)| *d = c.to_ascii_lowercase());
  if FOREIGN_BREAKOUT_TAGS.binary_search(&&buf[..tag.len()]).is_ok() { TagMatch::Hit(TagPending::BreakoutForeign) } else { TagMatch::None }
}
fn match_raw_text_tag(tag: &[u8], complete: bool) -> TagMatch {
  let cands: &[&'static str] = match tag.first().map(|&b| b | 0x20) {
    Some(b't') => &["textarea", "title"],
    Some(b's') => &["style", "script"],
    Some(b'x') => &["xmp"],
    Some(b'i') => &["iframe"],
    Some(b'n') => &["noembed", "noframes", "noscript"],
    Some(b'p') => &["plaintext"],
    _ => return TagMatch::None,
  };
  first_match(cands, |rt| check_tag(tag, rt.as_bytes(), complete, TagPending::OpenRaw(rt)))
}
struct NsStack {
  stack: [NsFrame; NS_STACK_CAP],
  len: u8,
  overflow: usize,
}
impl Default for NsStack {
  fn default() -> Self {
    Self { stack: [NsFrame::Svg; NS_STACK_CAP], len: 0, overflow: 0 }
  }
}
impl NsStack {
  fn top(&self) -> Option<NsFrame> {
    self.len.checked_sub(1).map(|i| self.stack[i as usize])
  }
  fn in_foreign(&self) -> bool {
    self.overflow > 0 || self.top().is_some_and(NsFrame::is_foreign)
  }
  fn is_root(&self) -> bool {
    self.len == 0 && self.overflow == 0
  }
  fn push(&mut self, frame: NsFrame) {
    if self.overflow == 0 && (self.len as usize) < NS_STACK_CAP {
      self.stack[self.len as usize] = frame;
      self.len += 1;
    } else if frame.is_foreign() {
      self.overflow = self.overflow.saturating_add(1);
    }
  }
  fn pop(&mut self, frame: NsFrame) {
    if self.overflow > 0 {
      self.overflow -= usize::from(frame.is_foreign());
    } else if self.top() == Some(frame) {
      self.len -= 1;
    } else if frame.is_math_ns() && self.in_foreign() {
      for idx in (0..self.len as usize).rev() {
        if self.stack[idx] == frame {
          self.len = idx as u8;
          return;
        } else if !self.stack[idx].is_math_ns() {
          break;
        }
      }
    }
  }
  fn pop_foreign(&mut self) {
    self.overflow = 0;
    while self.top().is_some_and(NsFrame::is_foreign) {
      self.len -= 1;
    }
  }
  fn classify_complete(&self, is_open: bool, tag: &str) -> TagPending {
    if let TagMatch::Hit(p) = self.classify_tag(is_open, tag.as_bytes(), true) { p } else { TagPending::None }
  }
  fn classify_tag(&self, is_open: bool, tag: &[u8], complete: bool) -> TagMatch {
    let (top, foreign, chk) = (self.top(), self.in_foreign(), |t: &[u8], p: TagPending| check_tag(tag, t, complete, p));
    if !is_open {
      if !foreign {
        return top.filter(|t| !t.is_foreign()).map_or(TagMatch::None, |t| chk(t.tag_bytes(), TagPending::CloseNs(t)));
      }
      return first_match(
        &[(b"svg".as_slice(), TagPending::CloseNs(NsFrame::Svg)), (b"math", TagPending::CloseNs(NsFrame::Math)), (b"br", TagPending::BreakoutForeign), (b"p", TagPending::BreakoutForeign)],
        |(t, p)| chk(t, p),
      )
      .or_else(|| match (self.overflow, top) {
        (0, Some(t @ (NsFrame::MathMglyph | NsFrame::MathMalignmark))) => chk(t.tag_bytes(), TagPending::CloseNs(t)).or_else(|| first_match(MATH_IPS, |f| chk(f.tag_bytes(), TagPending::CloseNs(f)))),
        _ => TagMatch::None,
      });
    }
    if foreign {
      return top
        .filter(|f| matches!(f, NsFrame::Svg | NsFrame::Math))
        .map_or(TagMatch::None, |f| chk(f.tag_bytes(), TagPending::OpenNs(f)))
        .or_else(|| chk(b"font", TagPending::ForeignFont))
        .or_else(|| {
          if self.overflow > 0 {
            return TagMatch::None;
          }
          let (ann, ips) = match top {
            Some(NsFrame::Svg) => (TagMatch::None, SVG_IPS),
            Some(NsFrame::Math) => (chk(b"annotation-xml", TagPending::MathAnnotationXml), MATH_IPS),
            _ => (TagMatch::None, &[][..]),
          };
          ann.or_else(|| first_match(ips, |f| chk(f.tag_bytes(), TagPending::OpenNs(f))))
        })
        .or_else(|| is_foreign_breakout_tag(tag, complete));
    }
    first_match(&[(b"template".as_slice(), TagPending::OpenTemplate), (b"svg", TagPending::OpenNs(NsFrame::Svg)), (b"math", TagPending::OpenNs(NsFrame::Math))], |(t, p)| chk(t, p))
      .or_else(|| {
        top
          .filter(|&t| (t as u8) >= NsFrame::MathMi as u8 && (t as u8) <= NsFrame::MathMtext as u8)
          .map_or(TagMatch::None, |_| first_match(&[(b"mglyph".as_slice(), TagPending::OpenNs(NsFrame::MathMglyph)), (b"malignmark", TagPending::OpenNs(NsFrame::MathMalignmark))], |(t, p)| chk(t, p)))
      })
      .or_else(|| match_raw_text_tag(tag, complete))
  }
  fn apply_ns_pending(&mut self, pending: TagPending, self_closing: bool, attr_matched: bool) {
    match pending {
      TagPending::OpenNs(frame) if !self_closing => self.push(frame),
      TagPending::CloseNs(frame) => self.pop(frame),
      TagPending::BreakoutForeign => self.pop_foreign(),
      TagPending::ForeignFont if attr_matched => self.pop_foreign(),
      TagPending::MathAnnotationXml if attr_matched && !self_closing => self.push(NsFrame::MathAnnotationXml),
      _ => {}
    }
  }
}
fn tail_window(bytes: &[u8], max: usize) -> (&[u8], bool) {
  (bytes.get(bytes.len().saturating_sub(max)..).unwrap_or(bytes), bytes.len() > max)
}
#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct ScriptEsc(u8);
impl ScriptEsc {
  const NONE: Self = Self(0);
  const COMMENT_START: Self = Self(1);
  const ESCAPED: Self = Self(3);
  const DOUBLE: Self = Self(6);
  const fn is_active(self) -> bool {
    self.0 > 0
  }
  const fn is_double(self) -> bool {
    self.0 >= 6
  }
  fn step(&mut self, bytes: &[u8]) {
    let (tail, reset) = tail_window(bytes, 3);
    if reset {
      self.0 = if self.0 >= 6 { 6 } else { 3 };
    }
    for &c in tail {
      self.0 = match (self.0, c) {
        (1, b'-') => 2,
        (2 | 4 | 5, b'-') => 5,
        (3, b'-') => 4,
        (1..=5, _) => 3,
        (6, b'-') => 7,
        (7 | 8, b'-') => 8,
        (6..=8, _) => 6,
        (o, _) => o,
      };
    }
  }
  fn on_gt(&mut self) {
    self.0 = match self.0 {
      1 | 2 | 5 | 8 => 0,
      6.. => 6,
      _ => 3,
    };
  }
}
#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct CommentState(u8, u8);
impl CommentState {
  fn step(&mut self, bytes: &[u8]) {
    let (tail, reset) = tail_window(bytes, 3);
    if reset {
      (self.0, self.1) = (2, 0);
    }
    for &c in tail {
      if self.0 == 0 && c == b'-' {
        (self.0, self.1) = (1, 1);
      } else {
        (self.0, self.1) = (
          2,
          match (self.1, c) {
            (3, b'-') => 1,
            (_, b'-') => (self.1 + 1).min(2),
            (2, b'!') => 3,
            _ => 0,
          },
        );
      }
    }
  }
  fn on_gt(&mut self) -> bool {
    self.0 < 2 || self.1 >= 2 || {
      (self.0, self.1) = (2, 0);
      false
    }
  }
}
#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct CdataState(u8);
impl CdataState {
  fn step(&mut self, bytes: &[u8]) {
    let (tail, reset) = tail_window(bytes, 2);
    if reset {
      self.0 = 0;
    }
    for &c in tail {
      self.0 = if c == b']' { (self.0 + 1).min(2) } else { 0 };
    }
  }
  fn on_gt(&mut self) -> bool {
    self.0 >= 2 || {
      self.0 = 0;
      false
    }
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
fn is_self_closing_before_gt(st: u8, seg: &[u8]) -> bool {
  if seg.is_empty() { st == 6 } else { seg[seg.len() - 1] == b'/' && (st != 5 || seg.iter().any(u8::is_ascii_whitespace)) }
}
#[inline]
fn advance_tag_state_no_eq(mut st: u8, mut seg: &[u8]) -> u8 {
  if seg.is_empty() {
    return st;
  }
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
  let end = seg.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(0, |p| p + 1);
  if end == 0 {
    return match st {
      2 => 3,
      6 => 1,
      s => s,
    };
  }
  let s = if seg[end - 1] == b'/' { 6 } else { 2 };
  if end < seg.len() { if s == 6 { 1 } else { 3 } } else { s }
}
pub fn html_tag_name_len(s: &str) -> usize {
  if s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) { 1 + s.as_bytes()[1..].iter().take_while(|&&b| !is_boundary_byte(b)).count() } else { 0 }
}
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
fn find_close_quote<const STOP_LT: bool>(b: &[u8], start: usize, q: u8) -> Option<usize> {
  let rest = &b[start..];
  if STOP_LT { memchr2(b'<', q, rest).filter(|&rel| rest[rel] == q).map(|rel| start + rel) } else { memchr(q, rest).map(|r| start + r) }
}
#[inline(always)]
fn scan_tag_unquoted_kernel<const STOP_LT: bool, const STOP_BRACE: bool>(b: &[u8], mut p: usize, st: &mut u8) -> TagScanStop {
  while p < b.len() {
    if *st == 4 {
      while p < b.len() && b[p].is_ascii_whitespace() {
        p += 1;
      }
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
    let delim = if STOP_LT {
      memchr3(b'>', b'<', b'=', &b[p..])
    } else if STOP_BRACE {
      memchr3(b'>', b'=', b'{', &b[p..])
    } else {
      memchr2(b'>', b'=', &b[p..])
    };
    let Some(rel) = delim else {
      if STOP_LT {
        *st = advance_tag_state_no_eq(*st, &b[p..]);
      }
      return TagScanStop::Eof;
    };
    let pos = p + rel;
    match b[pos] {
      b'>' => return TagScanStop::Gt(pos, !(pos > p && b[pos - 1] != b'/') && is_self_closing_before_gt(*st, &b[p..pos])),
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
/// Scans an HTML or component start-tag header starting immediately after `<` (or `<TagName`),
/// optionally invoking `brace_hook` on `{` to skip balanced template interpolations.
#[inline]
pub fn scan_tag_open_with(s: &str, brace_hook: Option<fn(&str) -> Option<usize>>) -> Result<(&str, &str, bool), TagOpenError> {
  if brace_hook.is_some() { scan_tag_open_inner::<true>(s, brace_hook) } else { scan_tag_open_inner::<false>(s, None) }
}
fn scan_gt_state(b: &[u8], mut step_gt: impl FnMut(&[u8]) -> bool) -> Option<usize> {
  let mut i = 0;
  while let Some(rel) = memchr(b'>', &b[i..]) {
    let gt = i + rel;
    if step_gt(&b[i..gt]) {
      return Some(gt + 1);
    }
    i = gt + 1;
  }
  None
}
fn scan_markup_decl_in(src: &str, allow_cdata: bool) -> Option<usize> {
  let r = src.strip_prefix('<')?;
  if let Some(after) = r.strip_prefix("!--") {
    let mut st = CommentState::default();
    scan_gt_state(after.as_bytes(), |seg| {
      st.step(seg);
      st.on_gt()
    })
    .map(|n| 4 + n)
  } else if allow_cdata && let Some(after) = r.strip_prefix("![CDATA[") {
    let mut st = CdataState(0);
    scan_gt_state(after.as_bytes(), |seg| {
      st.step(seg);
      st.on_gt()
    })
    .map(|n| 9 + n)
  } else if r.starts_with(['!', '?']) {
    memchr(b'>', r.as_bytes()).map(|i| i + 2)
  } else {
    None
  }
}
/// Scans an HTML markup declaration (`<!...>` or `<?...>`, including comments and CDATA) starting at `<`.
pub fn scan_markup_decl(src: &str) -> Option<usize> {
  scan_markup_decl_in(src, true)
}
/// Decodes a known ASCII HTML named character reference (without leading `&` or trailing `;`).
#[inline]
pub fn decode_named_entity(ent: &[u8]) -> Option<u8> {
  if !(2..=7).contains(&ent.len()) {
    return None;
  }
  let mut lo = [0u8; 7];
  lo.iter_mut().zip(ent).for_each(|(d, &s)| *d = s | 0x20);
  Some(match &lo[..ent.len()] {
    b"lt" => b'<',
    b"gt" => b'>',
    b"amp" => b'&',
    b"tab" => b'\t',
    b"sol" => b'/',
    b"quot" => b'"',
    b"apos" => b'\'',
    b"bsol" => b'\\',
    b"dash" | b"hyphen" => b'-',
    b"colon" => b':',
    b"dollar" => b'$',
    b"lowbar" => b'_',
    b"newline" => b'\n',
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
        out.push(if !overflow && val > 0 { char::from_u32(val).unwrap_or('\u{FFFD}') } else { '\u{FFFD}' });
        adv = idx + usize::from(rb.get(idx) == Some(&b';'));
      }
    } else if STRICT && rb.first().is_some_and(u8::is_ascii_alphabetic) {
      let len = rb.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
      if rb.get(len) == Some(&b';') {
        out.push(decode_named_entity(&rb[..len])? as char);
        adv = len + 1;
      }
    } else if !STRICT {
      let lim = rb.len().min(8);
      if let Some(k) = (0..lim).find(|&k| rb[k] == b';')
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
    let rest = &sb[pos..];
    let fast = rest.len().min(12);
    let next = rest[..fast].iter().position(|&c| c == b'&').or_else(|| (fast < rest.len()).then(|| memchr(b'&', &rest[fast..]).map(|k| fast + k)).flatten());
    let Some(i) = next else {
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
pub fn decode_entities(s: &str) -> Cow<'_, str> {
  decode_entities_inner::<false>(s).unwrap_or(Cow::Borrowed(s))
}
pub fn decode_entities_strict(s: &str) -> Option<Cow<'_, str>> {
  decode_entities_inner::<true>(s)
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
/// Finds the first `</tag([ \t\r\n\f/][^>]*)?>` closing tag in `src`, returning `(start_offset, end_offset)`.
pub fn find_raw_tag_close(src: &str, tag: &str) -> Option<(usize, usize)> {
  let (b, is_script, mut i, mut esc) = (src.as_bytes(), tag.eq_ignore_ascii_case("script"), 0, ScriptEsc::NONE);
  while let Some(rel) = if esc.is_active() { memchr2(b'<', b'>', &b[i..]) } else { memchr(b'<', &b[i..]) } {
    let pos = i + rel;
    if esc.is_active() {
      esc.step(&b[i..pos]);
    }
    if esc.is_active() && b[pos] == b'>' {
      esc.on_gt();
      i = pos + 1;
    } else if is_script && !esc.is_active() && src[pos..].starts_with("<!--") {
      (esc, i) = (ScriptEsc::COMMENT_START, pos + 4);
    } else if esc.is_double() && is_tag_match(&src[pos..], "</", b"script", false) {
      (esc, i) = (ScriptEsc::ESCAPED, pos + 8);
    } else if !esc.is_double() {
      match scan_close_tag_inner(&src[pos..], tag, false) {
        CloseTagScan::Matched(len) => return Some((pos, pos + len)),
        CloseTagScan::NoGt => return None,
        CloseTagScan::NoMatch if is_script && esc.is_active() && is_tag_match(&src[pos..], "<", b"script", false) => (esc, i) = (ScriptEsc::DOUBLE, pos + 7),
        CloseTagScan::NoMatch => {
          if esc.is_active() {
            esc.step(b"<");
          }
          i = pos + 1;
        }
      }
    } else {
      esc.step(b"<");
      i = pos + 1;
    }
  }
  None
}
fn scan_html_data<T>(src: &str, mut on_tag: impl FnMut(bool, &str, usize, usize, usize) -> Option<T>) -> Option<T> {
  let (b, mut i, mut ns, mut tmpl_ns) = (src.as_bytes(), 0usize, NsStack::default(), Vec::<(u8, usize)>::new());
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let pos = i + rel;
    match b.get(pos + 1).copied() {
      Some(b'/') if b.get(pos + 2).is_some_and(u8::is_ascii_alphabetic) => {
        let attr_start = pos + 2 + html_tag_name_len(&src[pos + 2..]);
        let tag = &src[pos + 2..attr_start];
        let (attr_end, after) = match scan_tag_open_with(&src[attr_start..], None) {
          Ok((_, rest, _)) => (src.len() - rest.len() - 1, src.len() - rest.len()),
          Err(TagOpenError::UnclosedQuote(_)) => {
            let gt = memchr(b'>', &b[attr_start..])?;
            (attr_start + gt, attr_start + gt + 1)
          }
          Err(_) => return None,
        };
        let pending = ns.classify_complete(false, tag);
        if tag.eq_ignore_ascii_case("template")
          && let Some((len, ov)) = tmpl_ns.pop()
        {
          (ns.len, ns.overflow) = (ns.len.min(len), ns.overflow.min(ov));
        } else if pending != TagPending::None {
          ns.apply_ns_pending(pending, false, false);
        } else if !ns.in_foreign()
          && tmpl_ns.is_empty()
          && let Some(hit) = on_tag(false, tag, pos, attr_start, attr_end)
        {
          return Some(hit);
        }
        i = after;
      }
      Some(b'/') => i = pos + 3 + memchr(b'>', &b[pos + 2..])?,
      Some(b'!' | b'?') => i = pos + scan_markup_decl_in(&src[pos..], ns.in_foreign())?,
      Some(c) if c.is_ascii_alphabetic() => {
        let attr_start = pos + 1 + html_tag_name_len(&src[pos + 1..]);
        let tag = &src[pos + 1..attr_start];
        let (attrs, rest, sc) = scan_tag_open_with(&src[attr_start..], None).ok()?;
        let after = src.len() - rest.len();
        if ns.in_foreign() {
          let pending = ns.classify_complete(true, tag);
          if pending == TagPending::BreakoutForeign || (pending == TagPending::ForeignFont && for_each_html_attr(attrs, |n, _| is_foreign_font_breakout_attr(n.as_bytes()))) {
            ns.pop_foreign();
          } else {
            let mut seen = false;
            let html_ann = pending == TagPending::MathAnnotationXml
              && for_each_html_attr(attrs, |n, v| {
                !seen && n.eq_ignore_ascii_case("encoding") && {
                  seen = true;
                  v.is_some_and(|v| is_html_annotation_encoding(v.as_bytes()))
                }
              });
            ns.apply_ns_pending(pending, sc, html_ann);
            i = after;
            continue;
          }
        }
        let pending = ns.classify_complete(true, tag);
        if matches!(pending, TagPending::OpenNs(NsFrame::MathMglyph | NsFrame::MathMalignmark)) && !sc {
          ns.apply_ns_pending(pending, false, false);
          i = after;
          continue;
        }
        if tmpl_ns.is_empty()
          && let Some(hit) = on_tag(true, tag, pos, attr_start, attr_start + attrs.len())
        {
          return Some(hit);
        }
        i = match pending {
          TagPending::OpenRaw("plaintext") => return None,
          TagPending::OpenRaw(_) => after + find_raw_tag_close(&src[after..], tag)?.1,
          TagPending::OpenTemplate => {
            tmpl_ns.push((ns.len, ns.overflow));
            after
          }
          TagPending::OpenNs(_) => {
            ns.apply_ns_pending(pending, sc, false);
            after
          }
          _ => after,
        };
      }
      _ => i = pos + 1,
    }
  }
  None
}
pub(crate) fn find_doctype_end(s: &str) -> usize {
  let (b, mut i) = (s.as_bytes(), if s.starts_with('\u{feff}') { 3 } else { 0 });
  loop {
    while i < b.len() && b[i].is_ascii_whitespace() {
      i += 1;
    }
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
pub fn find_head_close(s: &str) -> Option<usize> {
  find_doc_markers(s, true, false, false).0
}
type Span = (usize, usize);
pub(crate) fn find_doc_markers(s: &str, want_head: bool, want_html: bool, want_body: bool) -> (Option<usize>, Option<Span>, Option<Span>) {
  let (mut head_close, mut html_span, mut body_span) = (None, None, None);
  if want_head || want_html || want_body {
    let _ = scan_html_data(s, |is_open, tag, pos, attr_start, attr_end| {
      let flags = TagFlags::classify(tag);
      if is_open {
        if want_html && html_span.is_none() && flags.is_html() {
          html_span = Some((attr_start, attr_end));
        } else if flags.is_body() {
          if want_body && body_span.is_none() {
            body_span = Some((attr_start, attr_end));
          }
          return Some(());
        }
      } else if want_head && head_close.is_none() && flags.is_head() {
        head_close = Some(pos);
      }
      ((!want_head || head_close.is_some()) && (!want_html || html_span.is_some()) && (!want_body || body_span.is_some())).then_some(())
    });
  }
  (head_close, html_span, body_span)
}
pub(crate) fn for_each_html_attr<'a>(s: &'a str, mut f: impl FnMut(&'a str, Option<&'a str>) -> bool) -> bool {
  let (b, mut pos) = (s.as_bytes(), 0usize);
  while pos < b.len() {
    while pos < b.len() && (b[pos].is_ascii_whitespace() || b[pos] == b'/') {
      pos += 1;
    }
    if pos >= b.len() {
      break;
    }
    match scan_html_attr_with(s, pos, b.len(), |_, _| Ok(Some(1))) {
      Ok(Some(attr)) => {
        if f(attr.name, attr.val.map(|(_, _, vs, ve)| &s[vs..ve])) {
          return true;
        }
        pos = attr.next;
      }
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
const ATTR_NAME_STOP: [bool; 256] = {
  let mut t = [false; 256];
  let stops = b" \t\n\r\x0C=>/\"'{}";
  let mut i = 0;
  while i < stops.len() {
    t[stops[i] as usize] = true;
    i += 1;
  }
  t
};
/// Scans one HTML attribute starting at `start` within `src[..end]`.
#[inline]
pub fn scan_html_attr_with<'a>(src: &'a str, start: usize, end: usize, mut on_brace: impl FnMut(&str, bool) -> Result<Option<usize>, ()>) -> Result<Option<HtmlAttr<'a>>, AttrScanError> {
  let (slice, mut p) = (&src.as_bytes()[..end], start);
  p += slice[p..].iter().take_while(|&&b| !ATTR_NAME_STOP[b as usize]).count();
  if p == start {
    return Ok(None);
  }
  let (name, after_name) = (&src[start..p], p);
  p += slice[p..].iter().take_while(|b| b.is_ascii_whitespace()).count();
  if p >= slice.len() || slice[p] != b'=' {
    return Ok(Some(HtmlAttr { name, after_name, val: None, next: after_name }));
  }
  p += 1 + slice[p + 1..].iter().take_while(|b| b.is_ascii_whitespace()).count();
  if p >= slice.len() {
    return Err(AttrScanError::MissingValue(p));
  }
  let (val_start, qb) = (p, slice[p]);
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
    cur += slice[cur..].iter().take_while(|&&b| !ATTR_NAME_STOP[b as usize]).count();
    let Some(&c) = slice.get(cur) else { break };
    match c {
      b'=' | b'}' | b'"' | b'\'' => cur += 1,
      b'/' if slice.get(cur + 1) != Some(&b'>') => cur += 1,
      b'{' => match on_brace(&src[cur..end], false).map_err(|()| AttrScanError::UnbalancedBrace(cur))? {
        Some(adv) => {
          cur += adv;
          if slice.get(cur).is_none_or(u8::is_ascii_whitespace) {
            break;
          }
        }
        None => break,
      },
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
}
impl TagAttrTrack {
  fn push_byte(&mut self, c: u8, cap: usize) {
    if (self.len as usize) < cap {
      self.buf[self.len as usize] = c.to_ascii_lowercase();
      self.len += 1;
    } else {
      self.len = u8::MAX;
    }
  }
  fn finish_name(&mut self, pending: TagPending) {
    if !self.capture_val && self.len != 0 {
      if let Some(name) = (self.len != u8::MAX).then_some(&self.buf[..self.len as usize]) {
        match pending {
          TagPending::ForeignFont if is_foreign_font_breakout_attr(name) => self.matched = true,
          TagPending::MathAnnotationXml if !self.encoding_seen && name == b"encoding" => (self.encoding_seen, self.capture_val) = (true, true),
          _ => {}
        }
      }
      self.len = 0;
    }
  }
  fn finish_val(&mut self) {
    if self.capture_val {
      self.matched |= (self.len != u8::MAX).then_some(&self.buf[..self.len as usize]).is_some_and(is_html_annotation_encoding);
      (self.capture_val, self.len) = (false, 0);
    }
  }
  fn step_unquoted(&mut self, prev: u8, next: u8, c: u8, pending: TagPending) {
    if prev == 2 && next != 2 {
      self.finish_name(pending);
    } else if prev == 5 && next != 5 {
      self.finish_val();
    } else if prev == 3 && !matches!(next, 3 | 4) {
      self.capture_val = false;
    }
    if next == 2 || (next == 5 && self.capture_val) {
      self.push_byte(c, if next == 2 { 10 } else { 24 });
    }
  }
}
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
  #[default]
  Data,
  Tag(u8, u8, TagPending),
  Comment(CommentState),
  BogusDecl,
  Cdata(CdataState),
}
#[derive(Clone, Copy)]
enum TokKind {
  CloseTemplate,
  Tag(TagPending),
  ScriptEsc(ScriptEsc),
  Comment,
  Cdata,
  BogusDecl,
  GenericTag,
}
#[derive(Clone, Copy)]
enum Classify {
  None,
  Partial,
  Match(TokKind, usize),
}
fn scan_tag_unquoted_tracked(b: &[u8], i: usize, st: &mut u8, pending: TagPending, t: &mut TagAttrTrack) -> TagScanStop {
  for (p, &c) in b.iter().enumerate().skip(i) {
    let prev = *st;
    *st = match c {
      b'>' => return TagScanStop::Gt(p, prev == 6),
      b'<' => return TagScanStop::Lt(p),
      b'"' | b'\'' if prev == 4 => return TagScanStop::Quote(p, c),
      b'/' if prev <= 3 || prev == 6 => 6,
      _ => step_tag_attr_state(prev, c),
    };
    t.step_unquoted(prev, *st, c, pending);
  }
  TagScanStop::Eof
}
#[inline(always)]
fn match_tag_prefix(cand: &[u8], pre: &[u8], tag: &[u8]) -> Option<bool> {
  let (total, n) = (pre.len() + tag.len(), cand.len().min(pre.len() + tag.len()));
  let p = n.min(pre.len());
  if cand[..p] != pre[..p] || !cand[p..n].eq_ignore_ascii_case(&tag[..n - p]) {
    return None;
  }
  if cand.len() <= total { Some(false) } else { is_boundary_byte(cand[total]).then_some(true) }
}
fn is_foreign_font_breakout_attr(name: &[u8]) -> bool {
  matches!(name.len(), 4 | 5) && (name.eq_ignore_ascii_case(b"color") || name.eq_ignore_ascii_case(b"face") || name.eq_ignore_ascii_case(b"size"))
}
fn is_html_annotation_encoding(val: &[u8]) -> bool {
  val.eq_ignore_ascii_case(b"text/html") || val.eq_ignore_ascii_case(b"application/xhtml+xml")
}
#[derive(Default)]
pub(crate) struct TemplateScanState {
  depth: usize,
  ns: NsStack,
  raw_tag: Option<&'static str>,
  script_esc: ScriptEsc,
  mode: ScanMode,
  attr_track: TagAttrTrack,
  buf: [u8; SCAN_BUF_CAP],
  buf_len: u8,
}
impl TemplateScanState {
  #[inline]
  pub(crate) fn reset(&mut self) {
    (self.depth, self.ns.len, self.ns.overflow, self.raw_tag, self.script_esc, self.mode, self.buf_len) = (0, 0, 0, None, ScriptEsc::NONE, ScanMode::Data, 0);
  }
  #[inline]
  pub(crate) fn in_foreign(&self) -> bool {
    self.ns.in_foreign()
  }
  #[inline]
  pub(crate) fn is_html_data(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && !self.in_foreign()
  }
  #[inline(always)]
  pub(crate) fn emit_direct(&mut self, out: &mut String, scratch: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    if self.buf_len != 0 {
      self.flush_non_empty(out);
    }
    let direct = match elem {
      Some((tag, flags, is_open)) => self.try_direct_element(tag, flags, is_open),
      None if plain_text => self.mode == ScanMode::Data && !self.script_esc.is_active(),
      None => self.mode == ScanMode::Data && self.raw_tag.is_none() && self.ns.is_root(),
    };
    if direct {
      return write_fn(out, 0);
    }
    scratch.clear();
    if !write_fn(scratch, out.len()) {
      return false;
    }
    self.push_raw(scratch, out);
    true
  }
  #[inline(always)]
  fn try_direct_element(&mut self, tag: &str, flags: TagFlags, is_open: bool) -> bool {
    if self.mode != ScanMode::Data || self.raw_tag.is_some() {
      return false;
    }
    if self.ns.is_root() {
      if !flags.is_special_tmpl() {
        return true;
      }
      if flags.is_template() {
        if is_open {
          self.depth += 1;
          return true;
        }
        return self.depth.checked_sub(1).inspect(|&d| self.depth = d).is_some();
      }
      return is_open && tag.eq_ignore_ascii_case("svg") && {
        self.ns.push(NsFrame::Svg);
        true
      };
    }
    if !is_open && self.ns.in_foreign() && tag.eq_ignore_ascii_case("svg") {
      self.ns.pop(NsFrame::Svg);
      return true;
    }
    !flags.is_special_tmpl() && self.ns.classify_tag(is_open, tag.as_bytes(), true) == TagMatch::None
  }
  fn step_script_esc(&mut self, bytes: &[u8]) {
    if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc.is_active() {
      self.script_esc.step(bytes);
    }
  }
  #[cold]
  #[inline(never)]
  fn flush_non_empty(&mut self, out: &mut String) {
    let (buf, n) = (self.buf, self.buf_len as usize);
    self.buf_len = 0;
    self.step_script_esc(&buf[..n]);
    let text = String::from_utf8_lossy(&buf[..n]);
    if let Some(rest) = text.strip_prefix('<') { out.extend(["&lt;", rest]) } else { out.push_str(&text) }
  }
  pub(crate) fn finish(&mut self, out: &mut String) {
    if self.buf_len != 0 {
      self.flush_non_empty(out);
    }
    match self.mode {
      ScanMode::Data => {}
      ScanMode::Tag(st, q, p) => {
        if q != 0 {
          out.push(q as char);
        }
        out.push('>');
        self.finish_tag(p, st == 6 && q == 0);
      }
      ScanMode::Comment(c) => out.push_str(["-->", "->", ">"][if c.1 >= 2 { 2 } else { c.1 as usize }]),
      ScanMode::BogusDecl => out.push('>'),
      ScanMode::Cdata(cd) => out.push_str(["]]>", "]>", ">"][cd.0.min(2) as usize]),
    }
    self.mode = ScanMode::Data;
    if let Some(rt) = self.raw_tag.take() {
      if rt == "script" {
        out.push_str(if self.script_esc.is_double() { "</script></script>" } else { "</script>" });
        self.script_esc = ScriptEsc::NONE;
      } else if rt != "plaintext" {
        out.extend(["</", rt, ">"]);
      }
    }
    (0..std::mem::take(&mut self.depth)).for_each(|_| out.push_str("</template>"));
  }
  #[inline]
  fn classify(&self, cand: &[u8]) -> Classify {
    if cand.len() < 2 {
      return Classify::Partial;
    }
    let c1 = cand[1];
    let mut partial = false;
    let mut check = |pre: &[u8], name: &[u8], exact: bool, kind: TokKind| {
      let res = if exact { (cand[..cand.len().min(pre.len())] == pre[..cand.len().min(pre.len())]).then_some(cand.len() >= pre.len()) } else { match_tag_prefix(cand, pre, name) };
      match res {
        Some(true) => Some(Classify::Match(kind, pre.len() + name.len())),
        Some(false) => {
          partial = true;
          None
        }
        None => None,
      }
    };
    if c1 == b'/'
      && let Some(m) = check(b"</", b"template", false, TokKind::CloseTemplate)
    {
      return m;
    }
    if self.mode != ScanMode::Data {
      return if partial { Classify::Partial } else { Classify::None };
    }
    if let Some(rt) = self.raw_tag {
      let m = match rt {
        "script" if !self.script_esc.is_active() => check(b"<!--", b"", true, TokKind::Comment).or_else(|| check(b"</", b"script", false, TokKind::Tag(TagPending::CloseRaw))),
        "script" if !self.script_esc.is_double() => check(b"</", b"script", false, TokKind::Tag(TagPending::CloseRaw)).or_else(|| check(b"<", b"script", false, TokKind::ScriptEsc(ScriptEsc::DOUBLE))),
        "script" => check(b"</", b"script", false, TokKind::ScriptEsc(ScriptEsc::ESCAPED)),
        "plaintext" => None,
        _ => check(b"</", rt.as_bytes(), false, TokKind::Tag(TagPending::CloseRaw)),
      };
      return m.unwrap_or(if partial { Classify::Partial } else { Classify::None });
    }
    if c1 == b'!'
      && let Some(m) = check(b"<!--", b"", true, TokKind::Comment).or_else(|| self.in_foreign().then(|| check(b"<![CDATA[", b"", true, TokKind::Cdata)).flatten())
    {
      return m;
    }
    if partial {
      return Classify::Partial;
    }
    let (is_open, start) = match c1 {
      b'/' => match cand.get(2).copied() {
        Some(b) if b.is_ascii_alphabetic() => (false, 2),
        Some(_) => return Classify::Match(TokKind::BogusDecl, 2),
        None => return Classify::Partial,
      },
      b'!' | b'?' => return Classify::Match(TokKind::BogusDecl, 2),
      b if b.is_ascii_alphabetic() => (true, 1),
      _ => return Classify::None,
    };
    let end = start + cand[start..].iter().take_while(|&&c| !is_boundary_byte(c)).count();
    let complete = end < cand.len();
    if complete || cand.len() < SCAN_LOOKAHEAD {
      match self.ns.classify_tag(is_open, &cand[start..end], complete) {
        TagMatch::Hit(pending) => return Classify::Match(TokKind::Tag(pending), end),
        TagMatch::Partial => return Classify::Partial,
        TagMatch::None => {}
      }
    }
    Classify::Match(TokKind::GenericTag, 2)
  }
  fn apply_match(&mut self, kind: TokKind, tok: &str, out: &mut String) {
    if matches!(kind, TokKind::Tag(TagPending::OpenRaw("plaintext"))) || (matches!(kind, TokKind::CloseTemplate) && !(self.is_html_data() && self.depth > 0)) {
      out.extend(["&lt;", &tok[1..]]);
      return;
    }
    out.push_str(tok);
    self.mode = match kind {
      TokKind::CloseTemplate => {
        self.depth -= 1;
        ScanMode::Tag(1, 0, TagPending::None)
      }
      TokKind::Tag(p) => {
        if p.tracks_attrs() {
          self.attr_track = TagAttrTrack::default();
        }
        ScanMode::Tag(1, 0, p)
      }
      TokKind::ScriptEsc(v) => {
        self.script_esc = v;
        return;
      }
      TokKind::Comment if self.raw_tag == Some("script") => {
        self.script_esc = ScriptEsc::COMMENT_START;
        return;
      }
      TokKind::Comment => ScanMode::Comment(CommentState::default()),
      TokKind::Cdata => ScanMode::Cdata(CdataState(0)),
      TokKind::BogusDecl => ScanMode::BogusDecl,
      TokKind::GenericTag => ScanMode::Tag(0, 0, TagPending::None),
    };
  }
  fn finish_tag(&mut self, pending: TagPending, self_closing: bool) {
    self.mode = ScanMode::Data;
    match pending {
      TagPending::OpenTemplate => self.depth += 1,
      TagPending::OpenRaw(rt) => (self.raw_tag, self.script_esc) = (Some(rt), ScriptEsc::NONE),
      TagPending::CloseRaw => (self.raw_tag, self.script_esc) = (None, ScriptEsc::NONE),
      p => {
        let attr_matched = p.tracks_attrs() && {
          self.attr_track.finish_name(p);
          self.attr_track.finish_val();
          self.attr_track.matched
        };
        self.ns.apply_ns_pending(p, self_closing, attr_matched);
      }
    }
  }
  fn scan_lt(&mut self, s: &str, pos: usize, out: &mut String) -> Option<usize> {
    let cand = &s.as_bytes()[pos..s.len().min(pos + SCAN_LOOKAHEAD)];
    match self.classify(cand) {
      Classify::Partial => {
        self.buf[..cand.len()].copy_from_slice(cand);
        self.buf_len = cand.len() as u8;
        None
      }
      Classify::Match(kind, len) => {
        self.apply_match(kind, &s[pos..pos + len], out);
        Some(pos + len)
      }
      Classify::None => {
        out.push('<');
        self.step_script_esc(b"<");
        Some(pos + 1)
      }
    }
  }
  fn step_delim(&mut self, s: &str, i: usize, delim: u8, out: &mut String) -> Option<usize> {
    let b = s.as_bytes();
    let res = memchr2(b'<', delim, &b[i..]).map(|rel| (i + rel, b[i + rel] == delim));
    let end = res.map_or(b.len(), |(pos, _)| pos);
    out.push_str(&s[i..end]);
    let seg = &b[i..end];
    match &mut self.mode {
      ScanMode::Data => self.script_esc.step(seg),
      ScanMode::Comment(c) => c.step(seg),
      ScanMode::Cdata(cd) => cd.step(seg),
      ScanMode::Tag(_, q, p) if *q != 0 && p.tracks_attrs() && self.attr_track.capture_val => seg.iter().for_each(|&c| self.attr_track.push_byte(c, 24)),
      ScanMode::Tag(..) | ScanMode::BogusDecl => {}
    }
    let (pos, hit) = res?;
    if hit {
      out.push(delim as char);
      match self.mode {
        ScanMode::Data => self.script_esc.on_gt(),
        ScanMode::Tag(_, _, p) => {
          if p.tracks_attrs() {
            self.attr_track.finish_val();
          }
          self.mode = ScanMode::Tag(1, 0, p);
        }
        ScanMode::Comment(mut c) => self.mode = if c.on_gt() { ScanMode::Data } else { ScanMode::Comment(c) },
        ScanMode::BogusDecl => self.mode = ScanMode::Data,
        ScanMode::Cdata(mut cd) => self.mode = if cd.on_gt() { ScanMode::Data } else { ScanMode::Cdata(cd) },
      }
      Some(pos + 1)
    } else {
      match &mut self.mode {
        ScanMode::Comment(c) => (c.0, c.1) = (2, 0),
        ScanMode::Cdata(cd) => cd.0 = 0,
        ScanMode::Tag(_, q, p) if *q != 0 && p.tracks_attrs() && self.attr_track.capture_val => self.attr_track.push_byte(b'<', 24),
        _ => {}
      }
      self.scan_lt(s, pos, out)
    }
  }
  pub(crate) fn push_raw(&mut self, s: &str, out: &mut String) {
    let b = s.as_bytes();
    if b.is_empty() {
      return;
    }
    out.reserve(b.len());
    let mut i = 0usize;
    if self.buf_len > 0 {
      let old = self.buf_len as usize;
      let take = (SCAN_LOOKAHEAD - old).min(b.len());
      let mut tmp = [0u8; SCAN_LOOKAHEAD];
      tmp[..old].copy_from_slice(&self.buf[..old]);
      tmp[old..old + take].copy_from_slice(&b[..take]);
      match self.classify(&tmp[..old + take]) {
        Classify::Partial => {
          self.buf[..old + take].copy_from_slice(&tmp[..old + take]);
          self.buf_len = (old + take) as u8;
          return;
        }
        Classify::Match(kind, len) => {
          self.buf_len = 0;
          self.apply_match(kind, &String::from_utf8_lossy(&tmp[..len.max(old)]), out);
          i = len.saturating_sub(old);
        }
        Classify::None => {
          out.push_str(&String::from_utf8_lossy(&self.buf[..old]));
          self.buf_len = 0;
          self.step_script_esc(&tmp[..old]);
        }
      }
    }
    let mut copy_start = i;
    while i < b.len() {
      match self.mode {
        ScanMode::Data if self.raw_tag != Some("script") || !self.script_esc.is_active() => {
          let Some(rel) = memchr(b'<', &b[i..]) else {
            out.push_str(&s[copy_start..]);
            return;
          };
          let pos = i + rel;
          if self.raw_tag.is_none() && self.ns.is_root() && pos + 2 < b.len() {
            let (b1, b2) = (b[pos + 1], b[pos + 2]);
            if b1 == b'/' && b2 == b'>' {
              i = pos + 3;
              continue;
            }
            if (b1 == b'/' && b2.is_ascii_alphabetic() && (b2 | 0x20) != b't')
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
          if copy_start < pos {
            out.push_str(&s[copy_start..pos]);
          }
          let Some(n) = self.scan_lt(s, pos, out) else { return };
          (i, copy_start) = (n, n);
        }
        ScanMode::Tag(mut st, 0, p) => {
          match if p.tracks_attrs() { scan_tag_unquoted_tracked(b, i, &mut st, p, &mut self.attr_track) } else { scan_tag_unquoted_kernel::<true, false>(b, i, &mut st) } {
            TagScanStop::Gt(pos, sc) => {
              out.push_str(&s[i..=pos]);
              self.finish_tag(p, sc);
              (i, copy_start) = (pos + 1, pos + 1);
            }
            TagScanStop::Lt(pos) => {
              out.push_str(&s[i..pos]);
              self.mode = ScanMode::Tag(if st == 6 { 1 } else { st }, 0, p);
              let Some(n) = self.scan_lt(s, pos, out) else { return };
              (i, copy_start) = (n, n);
            }
            TagScanStop::Quote(pos, c) => {
              out.push_str(&s[i..=pos]);
              self.mode = ScanMode::Tag(1, c, p);
              (i, copy_start) = (pos + 1, pos + 1);
            }
            TagScanStop::Eof | TagScanStop::Brace(_) => {
              out.push_str(&s[i..]);
              self.mode = ScanMode::Tag(st, 0, p);
              return;
            }
          }
        }
        mode => {
          let delim = if let ScanMode::Tag(_, q, _) = mode { q } else { b'>' };
          let Some(n) = self.step_delim(s, i, delim, out) else { return };
          (i, copy_start) = (n, n);
        }
      }
    }
    if copy_start < b.len() {
      out.push_str(&s[copy_start..]);
    }
  }
}
