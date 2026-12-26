use crate::{
  escape::{first_mask_offset, has_zero_byte},
  sanitize::{StrSanitizeExt, TagFlags, TagFlagsExt, is_boundary_byte},
};
use memchr::{memchr, memchr2, memchr3};
use std::{borrow::Cow, prelude::v1::*};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum NsFrame {
  #[default]
  Svg,
  Math,
  MathMglyph,
  MathMalignmark,
  SvgForeignObject,
  SvgDesc,
  SvgTitle,
  MathAnnotationXml,
  MathMi,
  MathMo,
  MathMn,
  MathMs,
  MathMtext,
}

impl NsFrame {
  const fn is_foreign(self) -> bool {
    matches!(self, Self::Svg | Self::Math | Self::MathMglyph | Self::MathMalignmark)
  }
  const fn is_math_text_ip(self) -> bool {
    matches!(self, Self::MathMi | Self::MathMo | Self::MathMn | Self::MathMs | Self::MathMtext)
  }
  const fn is_math_ns(self) -> bool {
    matches!(self, Self::Math | Self::MathMglyph | Self::MathMalignmark | Self::MathAnnotationXml | Self::MathMi | Self::MathMo | Self::MathMn | Self::MathMs | Self::MathMtext)
  }
  const fn tag_bytes(self) -> &'static [u8] {
    match self {
      Self::Svg => b"svg",
      Self::Math => b"math",
      Self::MathMglyph => b"mglyph",
      Self::MathMalignmark => b"malignmark",
      Self::SvgForeignObject => b"foreignobject",
      Self::SvgDesc => b"desc",
      Self::SvgTitle => b"title",
      Self::MathAnnotationXml => b"annotation-xml",
      Self::MathMi => b"mi",
      Self::MathMo => b"mo",
      Self::MathMn => b"mn",
      Self::MathMs => b"ms",
      Self::MathMtext => b"mtext",
    }
  }
}

const FOREIGN_BREAKOUT_TAGS: &[&[u8]] = &[
  b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
  b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
];
const SVG_INTEGRATION_POINTS: &[NsFrame] = &[NsFrame::SvgForeignObject, NsFrame::SvgDesc, NsFrame::SvgTitle];
const MATH_INTEGRATION_POINTS: &[NsFrame] = &[NsFrame::MathMi, NsFrame::MathMo, NsFrame::MathMn, NsFrame::MathMs, NsFrame::MathMtext];
const NS_STACK_CAP: usize = 64;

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
  #[inline]
  fn hit(self) -> TagPending {
    if let Self::Hit(p) = self { p } else { TagPending::None }
  }
}

#[inline]
fn check_tags(cand: &[u8], list: &[(&[u8], TagPending)], complete: bool) -> TagMatch {
  for &(target, pending) in list {
    let m = check_tag(cand, target, complete, pending);
    if m != TagMatch::None {
      return m;
    }
  }
  TagMatch::None
}

#[inline]
fn check_frames(cand: &[u8], frames: &[NsFrame], complete: bool, wrap: fn(NsFrame) -> TagPending) -> TagMatch {
  for &f in frames {
    let m = check_tag(cand, f.tag_bytes(), complete, wrap(f));
    if m != TagMatch::None {
      return m;
    }
  }
  TagMatch::None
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
fn is_foreign_breakout_tag(tag: &[u8], complete: bool) -> TagMatch {
  if !complete {
    return if FOREIGN_BREAKOUT_TAGS.iter().any(|&t| tag.len() <= t.len() && t[..tag.len()].eq_ignore_ascii_case(tag)) { TagMatch::Partial } else { TagMatch::None };
  }
  if tag.is_empty() || tag.len() > 10 {
    return TagMatch::None;
  }
  let mut buf = [0u8; 10];
  for (dst, &c) in buf.iter_mut().zip(tag) {
    *dst = c.to_ascii_lowercase();
  }
  if FOREIGN_BREAKOUT_TAGS.binary_search(&&buf[..tag.len()]).is_ok() { TagMatch::Hit(TagPending::BreakoutForeign) } else { TagMatch::None }
}

#[inline]
fn match_raw_text_tag(tag: &[u8], complete: bool) -> TagMatch {
  let Some(&b0) = tag.first() else { return TagMatch::None };
  let cands: &[&'static str] = match b0 | 0x20 {
    b't' => &["textarea", "title"],
    b's' => &["style", "script"],
    b'x' => &["xmp"],
    b'i' => &["iframe"],
    b'n' => &["noembed", "noframes", "noscript"],
    b'p' => &["plaintext"],
    _ => return TagMatch::None,
  };
  for &rt in cands {
    let m = check_tag(tag, rt.as_bytes(), complete, TagPending::OpenRaw(rt));
    if m != TagMatch::None {
      return m;
    }
  }
  TagMatch::None
}

#[inline]
fn is_foreign_font_breakout_attr(name: &[u8]) -> bool {
  name.eq_ignore_ascii_case(b"color") || name.eq_ignore_ascii_case(b"face") || name.eq_ignore_ascii_case(b"size")
}

#[inline]
fn is_html_annotation_encoding(val: &[u8]) -> bool {
  val.eq_ignore_ascii_case(b"text/html") || val.eq_ignore_ascii_case(b"application/xhtml+xml")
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
  #[inline]
  fn top(&self) -> Option<NsFrame> {
    self.len.checked_sub(1).map(|i| self.stack[i as usize])
  }
  #[inline]
  fn in_foreign(&self) -> bool {
    self.overflow > 0 || self.top().is_some_and(NsFrame::is_foreign)
  }
  #[inline]
  fn is_root(&self) -> bool {
    self.len == 0 && self.overflow == 0
  }
  #[inline]
  fn has_overflow(&self) -> bool {
    self.overflow > 0
  }
  #[inline]
  fn snapshot(&self) -> (u8, usize) {
    (self.len, self.overflow)
  }
  #[inline]
  fn restore(&mut self, (len, overflow): (u8, usize)) {
    self.len = self.len.min(len);
    self.overflow = self.overflow.min(overflow);
  }
  fn push(&mut self, frame: NsFrame) {
    let len = self.len as usize;
    if self.overflow == 0 && len < NS_STACK_CAP {
      self.stack[len] = frame;
      self.len += 1;
    } else if frame.is_foreign() {
      self.overflow = self.overflow.saturating_add(1);
    }
  }
  fn pop(&mut self, frame: NsFrame) {
    if self.overflow > 0 {
      if frame.is_foreign() {
        self.overflow -= 1;
      }
      return;
    }
    if self.top() == Some(frame) {
      self.len -= 1;
      return;
    }
    if frame.is_math_ns() && self.in_foreign() {
      let mut idx = self.len as usize;
      while idx > 0 {
        idx -= 1;
        let cur = self.stack[idx];
        if cur == frame {
          self.len = idx as u8;
          return;
        }
        if !cur.is_math_ns() {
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
  #[inline]
  fn classify_tag(&self, is_open: bool, tag: &[u8], complete: bool) -> TagMatch {
    let top = self.top();
    let foreign = self.in_foreign();
    if !is_open {
      if foreign {
        return check_tags(
          tag,
          &[(b"svg", TagPending::CloseNs(NsFrame::Svg)), (b"math", TagPending::CloseNs(NsFrame::Math)), (b"br", TagPending::BreakoutForeign), (b"p", TagPending::BreakoutForeign)],
          complete,
        )
        .or_else(|| {
          if !self.has_overflow()
            && let Some(t @ (NsFrame::MathMglyph | NsFrame::MathMalignmark)) = top
          {
            check_tag(tag, t.tag_bytes(), complete, TagPending::CloseNs(t)).or_else(|| check_frames(tag, MATH_INTEGRATION_POINTS, complete, TagPending::CloseNs))
          } else {
            TagMatch::None
          }
        });
      }
      return top.filter(|t| !t.is_foreign()).map_or(TagMatch::None, |t| check_tag(tag, t.tag_bytes(), complete, TagPending::CloseNs(t)));
    }
    if foreign {
      return (match top {
        Some(NsFrame::Svg) => check_tag(tag, b"svg", complete, TagPending::OpenNs(NsFrame::Svg)),
        Some(NsFrame::Math) => check_tag(tag, b"math", complete, TagPending::OpenNs(NsFrame::Math)),
        _ => TagMatch::None,
      })
      .or_else(|| check_tag(tag, b"font", complete, TagPending::ForeignFont))
      .or_else(|| {
        if self.has_overflow() {
          return TagMatch::None;
        }
        let m = if top == Some(NsFrame::Math) { check_tag(tag, b"annotation-xml", complete, TagPending::MathAnnotationXml) } else { TagMatch::None };
        m.or_else(|| {
          let ips = match top {
            Some(NsFrame::Svg) => SVG_INTEGRATION_POINTS,
            Some(NsFrame::Math) => MATH_INTEGRATION_POINTS,
            _ => &[],
          };
          check_frames(tag, ips, complete, TagPending::OpenNs)
        })
      })
      .or_else(|| is_foreign_breakout_tag(tag, complete));
    }
    check_tags(tag, &[(b"template", TagPending::OpenTemplate), (b"svg", TagPending::OpenNs(NsFrame::Svg)), (b"math", TagPending::OpenNs(NsFrame::Math))], complete)
      .or_else(|| {
        if top.is_some_and(|t| !t.is_foreign() && t.is_math_text_ip()) {
          check_tags(tag, &[(b"mglyph", TagPending::OpenNs(NsFrame::MathMglyph)), (b"malignmark", TagPending::OpenNs(NsFrame::MathMalignmark))], complete)
        } else {
          TagMatch::None
        }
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
    if bytes.len() > 3 {
      self.0 = if self.0 >= 6 { 6 } else { 3 };
    }
    for &c in bytes.get(bytes.len().saturating_sub(3)..).unwrap_or(bytes) {
      self.0 = match (self.0, c) {
        (1, b'-') => 2,
        (2 | 4 | 5, b'-') => 5,
        (3, b'-') => 4,
        (1..=5, _) => 3,
        (6, b'-') => 7,
        (7 | 8, b'-') => 8,
        (6..=8, _) => 6,
        (other, _) => other,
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
  fn reset_body(&mut self) {
    (self.0, self.1) = (2, 0);
  }
  fn step(&mut self, bytes: &[u8]) {
    if bytes.len() > 3 {
      self.reset_body();
    }
    for &c in bytes.get(bytes.len().saturating_sub(3)..).unwrap_or(bytes) {
      if self.0 == 0 && c == b'-' {
        (self.0, self.1) = (1, 1);
      } else {
        self.0 = 2;
        self.1 = match (self.1, c) {
          (3, b'-') => 1,
          (_, b'-') => (self.1 + 1).min(2),
          (2, b'!') => 3,
          _ => 0,
        };
      }
    }
  }
  fn on_gt(&mut self) -> bool {
    self.0 < 2 || self.1 >= 2 || {
      self.reset_body();
      false
    }
  }
  const fn close_suffix(self) -> &'static str {
    ["-->", "->", ">"][if self.1 >= 2 { 2 } else { self.1 as usize }]
  }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct CdataState(u8);

impl CdataState {
  fn step(&mut self, bytes: &[u8]) {
    if bytes.len() > 2 {
      self.0 = 0;
    }
    for &c in bytes.get(bytes.len().saturating_sub(2)..).unwrap_or(bytes) {
      self.0 = if c == b']' { (self.0 + 1).min(2) } else { 0 };
    }
  }
  fn on_gt(&mut self) -> bool {
    self.0 >= 2 || {
      self.0 = 0;
      false
    }
  }
  const fn close_suffix(self) -> &'static str {
    ["]]>", "]>", ">"][if self.0 >= 2 { 2 } else { self.0 as usize }]
  }
}

#[inline]
fn step_tag_attr_state(st: u8, c: u8) -> u8 {
  if c.is_ascii_whitespace() {
    match st {
      2 => 3,
      0 | 5 | 6 => 1,
      _ => st,
    }
  } else if matches!(st, 2 | 3) && c == b'=' {
    4
  } else if matches!(st, 1 | 3 | 6) {
    2
  } else if st == 4 {
    5
  } else {
    st
  }
}

#[inline]
fn is_self_closing_before_gt(st: u8, seg: &[u8]) -> bool {
  if seg.is_empty() {
    return st == 6;
  }
  if seg[seg.len() - 1] != b'/' {
    return false;
  }
  let mut slash_start = seg.len() - 1;
  while slash_start > 0 && seg[slash_start - 1] == b'/' {
    slash_start -= 1;
  }
  let slashes = seg.len() - slash_start;
  if st == 5 && !seg[..slash_start].iter().any(u8::is_ascii_whitespace) {
    return false;
  }
  if slash_start == 0 { if st == 6 { slashes & 1 == 0 } else { slashes & 1 == 1 } } else { slashes & 1 == 1 }
}

#[inline]
fn advance_tag_state_no_eq(mut st: u8, mut seg: &[u8]) -> u8 {
  if seg.is_empty() {
    return st;
  }
  if st == 5 {
    let Some(ws) = seg.iter().position(u8::is_ascii_whitespace) else {
      return 5;
    };
    st = 1;
    seg = &seg[ws + 1..];
    if seg.is_empty() {
      return 1;
    }
  } else if st == 0 {
    let Some(pos) = seg.iter().position(|&c| c.is_ascii_whitespace() || c == b'/') else {
      return 0;
    };
    st = if seg[pos] == b'/' { 6 } else { 1 };
    seg = &seg[pos + 1..];
    if seg.is_empty() {
      return st;
    }
  }
  let mut end = seg.len();
  while end > 0 && seg[end - 1].is_ascii_whitespace() {
    end -= 1;
  }
  let saw_ws = end < seg.len();
  if end == 0 {
    return match st {
      2 => 3,
      6 => 1,
      s => s,
    };
  }
  let s = if seg[end - 1] == b'/' {
    let mut slash_start = end - 1;
    while slash_start > 0 && seg[slash_start - 1] == b'/' {
      slash_start -= 1;
    }
    let slashes = end - slash_start;
    let is_6 = if slash_start == 0 { if st == 6 { slashes & 1 == 0 } else { slashes & 1 == 1 } } else { slashes & 1 == 1 };
    if is_6 { 6 } else { 2 }
  } else {
    2
  };
  if saw_ws { if s == 6 { 1 } else { 3 } } else { s }
}

pub fn html_tag_name_len(s: &str) -> usize {
  if s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) { 1 + s.as_bytes()[1..].iter().take_while(|&&b| !is_boundary_byte(b)).count() } else { 0 }
}

#[inline]
fn skip_quoted_string(bytes: &[u8], q: u8, mut cur: usize) -> Option<usize> {
  let fast_end = (cur + 24).min(bytes.len());
  while cur < fast_end {
    let c = bytes[cur];
    if c == q {
      return Some(cur + 1);
    }
    if c == b'\\' {
      cur += 2;
      if cur > bytes.len() {
        return None;
      }
      continue;
    }
    cur += 1;
  }
  loop {
    let off = memchr2(q, b'\\', &bytes[cur..])?;
    cur += off;
    if bytes[cur] == b'\\' {
      cur += 2;
      if cur > bytes.len() {
        return None;
      }
    } else {
      return Some(cur + 1);
    }
  }
}

/// Scans `bytes` outside quoted string literals (`"..."` / `'...'` with `\` escapes),
/// returning the first byte index where `f(idx, byte)` returns `true`.
pub fn scan_unquoted_bytes(bytes: &[u8], mut f: impl FnMut(usize, u8) -> bool) -> Option<usize> {
  let mut i = 0;
  while i < bytes.len() {
    let b = bytes[i];
    if matches!(b, b'"' | b'\'') {
      i = skip_quoted_string(bytes, b, i + 1)?;
    } else if f(i, b) {
      return Some(i);
    } else {
      i += 1;
    }
  }
  None
}

#[inline(always)]
const fn swar_brace_mask(w: u64) -> u64 {
  has_zero_byte(w ^ 0x7B7B_7B7B_7B7B_7B7B) | has_zero_byte(w ^ 0x7D7D_7D7D_7D7D_7D7D) | has_zero_byte(w ^ 0x2222_2222_2222_2222) | has_zero_byte(w ^ 0x2727_2727_2727_2727)
}

/// Finds the matching `}` for an already-opened `{`, skipping nested `{...}` and quoted strings.
pub fn find_closing_brace(text: &str) -> Option<usize> {
  let bytes = text.as_bytes();
  let mut depth = 0usize;
  let mut i = 0usize;
  'outer: while i < bytes.len() {
    let (chunks, rem) = bytes[i..].as_chunks::<8>();
    let mut base = i;
    for chunk in chunks {
      let mut m = swar_brace_mask(u64::from_le_bytes(*chunk));
      while m != 0 {
        let pos = base + first_mask_offset(m);
        m &= m - 1;
        match bytes[pos] {
          b'{' => depth += 1,
          b'}' => {
            if depth == 0 {
              return Some(pos);
            }
            depth -= 1;
          }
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
        b'}' => {
          if depth == 0 {
            return Some(base + j);
          }
          depth -= 1;
        }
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
  if STOP_LT {
    let rest = &b[start..];
    memchr2(b'<', q, rest).filter(|&rel| rest[rel] == q).map(|rel| start + rel)
  } else {
    find_quote_fast(b, start, q)
  }
}

#[inline(always)]
fn find_tag_delim<const STOP_LT: bool, const STOP_BRACE: bool>(b: &[u8], p: usize) -> Option<usize> {
  if STOP_LT {
    memchr3(b'>', b'<', b'=', &b[p..]).map(|r| p + r)
  } else if STOP_BRACE {
    memchr3(b'>', b'=', b'{', &b[p..]).map(|r| p + r)
  } else {
    find_gt_or_eq_fast(b, p)
  }
}

#[inline(always)]
fn scan_tag_unquoted_kernel<const STOP_LT: bool, const STOP_BRACE: bool>(b: &[u8], mut p: usize, st: &mut u8) -> TagScanStop {
  while p < b.len() {
    if *st == 4 {
      if b[p].is_ascii_whitespace() {
        p += 1;
        while p < b.len() && b[p].is_ascii_whitespace() {
          p += 1;
        }
        if p >= b.len() {
          return TagScanStop::Eof;
        }
      }
      match b[p] {
        c @ (b'"' | b'\'') => {
          if let Some(q_pos) = find_close_quote::<STOP_LT>(b, p + 1, c) {
            *st = 1;
            p = q_pos + 1;
            continue;
          }
          return TagScanStop::Quote(p, c);
        }
        b'>' => return TagScanStop::Gt(p, false),
        b'<' if STOP_LT => return TagScanStop::Lt(p),
        b'{' if STOP_BRACE => return TagScanStop::Brace(p),
        _ => {
          *st = 5;
          p += 1;
        }
      }
      continue;
    }
    let Some(pos) = find_tag_delim::<STOP_LT, STOP_BRACE>(b, p) else {
      if STOP_LT {
        *st = advance_tag_state_no_eq(*st, &b[p..]);
      }
      return TagScanStop::Eof;
    };
    match b[pos] {
      b'>' => {
        let self_closing = if pos > p && b[pos - 1] != b'/' { false } else { is_self_closing_before_gt(*st, &b[p..pos]) };
        return TagScanStop::Gt(pos, self_closing);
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
        *st = next_st;
        p = pos + 1;
        if next_st == 4 && p < b.len() && matches!(b[p], b'"' | b'\'') {
          let c = b[p];
          if let Some(q_pos) = find_close_quote::<STOP_LT>(b, p + 1, c) {
            *st = 1;
            p = q_pos + 1;
          } else {
            return TagScanStop::Quote(p, c);
          }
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
fn find_gt_or_eq_fast(b: &[u8], p: usize) -> Option<usize> {
  let rest = &b[p..];
  if rest.len() >= 16 {
    let w0 = u64::from_le_bytes([rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7]]);
    let m0 = has_zero_byte(w0 ^ 0x3D3D_3D3D_3D3D_3D3D) | has_zero_byte(w0 ^ 0x3E3E_3E3E_3E3E_3E3E);
    if m0 != 0 {
      return Some(p + first_mask_offset(m0));
    }
    let w1 = u64::from_le_bytes([rest[8], rest[9], rest[10], rest[11], rest[12], rest[13], rest[14], rest[15]]);
    let m1 = has_zero_byte(w1 ^ 0x3D3D_3D3D_3D3D_3D3D) | has_zero_byte(w1 ^ 0x3E3E_3E3E_3E3E_3E3E);
    if m1 != 0 {
      return Some(p + 8 + first_mask_offset(m1));
    }
    return memchr2(b'>', b'=', &rest[16..]).map(|r| p + 16 + r);
  }
  memchr2(b'>', b'=', rest).map(|r| p + r)
}

#[inline(always)]
fn find_quote_fast(b: &[u8], start: usize, q: u8) -> Option<usize> {
  let rest = &b[start..];
  if rest.len() >= 16 {
    let q_splat = u64::from_ne_bytes([q; 8]);
    let w0 = u64::from_le_bytes([rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7]]);
    let m0 = has_zero_byte(w0 ^ q_splat);
    if m0 != 0 {
      return Some(start + first_mask_offset(m0));
    }
    let w1 = u64::from_le_bytes([rest[8], rest[9], rest[10], rest[11], rest[12], rest[13], rest[14], rest[15]]);
    let m1 = has_zero_byte(w1 ^ q_splat);
    if m1 != 0 {
      return Some(start + 8 + first_mask_offset(m1));
    }
    return memchr(q, &rest[16..]).map(|r| start + 16 + r);
  }
  memchr(q, rest).map(|r| start + r)
}

#[inline(always)]
fn scan_tag_open_inner<const HAS_BRACE: bool>(s: &str, brace_hook: Option<fn(&str) -> Option<usize>>) -> Result<(&str, &str, bool), TagOpenError> {
  let b = s.as_bytes();
  let (mut p, mut st) = (0usize, 0u8);
  while p < b.len() {
    let c = b[p];
    if c == b'>' {
      return Ok((&s[..p], &s[p + 1..], false));
    }
    if c.is_ascii_whitespace() {
      p += 1;
      st = 1;
      break;
    }
    if c == b'/' || (HAS_BRACE && c == b'{') {
      break;
    }
    p += 1;
  }
  loop {
    match scan_tag_unquoted_kernel::<false, HAS_BRACE>(b, p, &mut st) {
      TagScanStop::Gt(pos, self_closing) => {
        let end = if self_closing { pos - 1 } else { pos };
        return Ok((&s[..end], &s[pos + 1..], self_closing));
      }
      TagScanStop::Quote(pos, _) => return Err(TagOpenError::UnclosedQuote(pos)),
      TagScanStop::Brace(pos) => {
        let Some(hook) = brace_hook else { unreachable!() };
        p = pos + 2 + hook(&s[pos + 1..]).ok_or(TagOpenError::UnbalancedBrace(pos))?;
        st = 1;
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

#[inline]
fn decode_named_entity(ent: &[u8]) -> Option<char> {
  match ent.len() {
    2 => match ent[0] | 0x20 {
      b'l' if (ent[1] | 0x20) == b't' => Some('<'),
      b'g' if (ent[1] | 0x20) == b't' => Some('>'),
      _ => None,
    },
    3 => match ent[0] | 0x20 {
      b'a' if ent.eq_ignore_ascii_case(b"amp") => Some('&'),
      b't' if ent.eq_ignore_ascii_case(b"tab") => Some('\t'),
      b's' if ent.eq_ignore_ascii_case(b"sol") => Some('/'),
      _ => None,
    },
    4 => match ent[0] | 0x20 {
      b'q' if ent.eq_ignore_ascii_case(b"quot") => Some('"'),
      b'a' if ent.eq_ignore_ascii_case(b"apos") => Some('\''),
      b'b' if ent.eq_ignore_ascii_case(b"bsol") => Some('\\'),
      _ => None,
    },
    5 if (ent[0] | 0x20) == b'c' && ent.eq_ignore_ascii_case(b"colon") => Some(':'),
    7 if (ent[0] | 0x20) == b'n' && ent.eq_ignore_ascii_case(b"newline") => Some('\n'),
    _ => None,
  }
}

/// Decodes HTML numeric character references and common named entities.
pub fn decode_entities(s: &str) -> Cow<'_, str> {
  let sb = s.as_bytes();
  let Some(first) = memchr(b'&', sb) else {
    return Cow::Borrowed(s);
  };
  let mut out = String::with_capacity(sb.len());
  out.push_str(&s[..first]);
  let mut pos = first + 1;
  loop {
    let rb = &sb[pos..];
    if rb.first() == Some(&b'#') {
      let mut idx = 1usize;
      let is_hex = matches!(rb.get(1), Some(b'x' | b'X'));
      if is_hex {
        idx = 2;
      }
      let start_d = idx;
      let mut val = 0u32;
      let mut overflow = false;
      if is_hex {
        while idx < rb.len() {
          let c = rb[idx];
          let d = if c.is_ascii_digit() {
            c - b'0'
          } else if matches!(c | 0x20, b'a'..=b'f') {
            (c | 0x20) - b'a' + 10
          } else {
            break;
          };
          if val > 0x0010_FFFF {
            overflow = true;
          } else {
            val = (val << 4) | u32::from(d);
          }
          idx += 1;
        }
      } else {
        while idx < rb.len() && rb[idx].is_ascii_digit() {
          let d = rb[idx] - b'0';
          if val > 0x0010_FFFF {
            overflow = true;
          } else {
            val = val.saturating_mul(10).saturating_add(u32::from(d));
          }
          idx += 1;
        }
      }
      if idx > start_d {
        let ch = if !overflow && val > 0 { char::from_u32(val).unwrap_or('\u{FFFD}') } else { '\u{FFFD}' };
        out.push(ch);
        if rb.get(idx) == Some(&b';') {
          idx += 1;
        }
        pos += idx;
      } else {
        out.push('&');
      }
    } else {
      let lim = rb.len().min(8);
      let mut semi = None;
      for (k, &c) in rb[..lim].iter().enumerate() {
        if c == b';' {
          semi = Some(k);
          break;
        }
      }
      if let Some(e) = semi
        && let Some(c) = decode_named_entity(&rb[..e])
      {
        out.push(c);
        pos += e + 1;
      } else {
        out.push('&');
      }
    }
    let Some(i) = memchr(b'&', &sb[pos..]) else {
      out.push_str(&s[pos..]);
      break;
    };
    if i > 0 {
      out.push_str(&s[pos..pos + i]);
    }
    pos += i + 1;
  }
  Cow::Owned(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseTagScan {
  Matched(usize),
  NoMatch,
  NoGt,
}

impl CloseTagScan {
  fn matched(self) -> Option<usize> {
    if let Self::Matched(n) = self { Some(n) } else { None }
  }
}

fn scan_close_tag_inner(src: &str, tag: &str, exact: bool) -> CloseTagScan {
  let Some(rest) = src.strip_prefix("</") else { return CloseTagScan::NoMatch };
  if !(if exact { rest.starts_with(tag) } else { rest.has_ascii_prefix(tag.as_bytes()) }) {
    return CloseTagScan::NoMatch;
  }
  let after = &rest[tag.len()..];
  match after.as_bytes().first() {
    Some(b'>') => CloseTagScan::Matched(tag.len() + 3),
    Some(b) if b.is_ascii_whitespace() || *b == b'/' => memchr(b'>', after.as_bytes()).map_or(CloseTagScan::NoGt, |pos| CloseTagScan::Matched(tag.len() + 2 + pos + 1)),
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
  scan_close_tag_inner(src, tag, false).matched()
}

pub fn scan_close_tag_exact(src: &str, tag: &str) -> Option<usize> {
  scan_close_tag_inner(src, tag, true).matched()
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
    } else if esc.is_double() {
      if src[pos..].is_tag_match("</", b"script", false) {
        (esc, i) = (ScriptEsc::ESCAPED, pos + 8);
      } else {
        esc.step(b"<");
        i = pos + 1;
      }
    } else {
      match scan_close_tag_inner(&src[pos..], tag, false) {
        CloseTagScan::Matched(len) => return Some((pos, pos + len)),
        CloseTagScan::NoGt => return None,
        CloseTagScan::NoMatch if is_script && esc.is_active() && src[pos..].is_tag_match("<", b"script", false) => (esc, i) = (ScriptEsc::DOUBLE, pos + 7),
        CloseTagScan::NoMatch => {
          if esc.is_active() {
            esc.step(b"<");
          }
          i = pos + 1;
        }
      }
    }
  }
  None
}

fn is_html_annotation_xml(attrs: &str) -> bool {
  let mut encoding_seen = false;
  attrs.for_each_html_attr(|name, val| {
    if !encoding_seen && name.eq_ignore_ascii_case("encoding") {
      encoding_seen = true;
      return val.is_some_and(|v| is_html_annotation_encoding(v.as_bytes()));
    }
    false
  })
}

fn scan_html_data<T>(src: &str, mut on_tag: impl FnMut(bool, &str, usize, usize, usize) -> Option<T>) -> Option<T> {
  let b = src.as_bytes();
  let (mut i, mut ns, mut tmpl_ns) = (0usize, NsStack::default(), Vec::<(u8, usize)>::new());
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let pos = i + rel;
    match b.get(pos + 1).copied() {
      Some(b'/') => {
        if b.get(pos + 2).is_some_and(u8::is_ascii_alphabetic) {
          let name_len = html_tag_name_len(&src[pos + 2..]);
          let tag = &src[pos + 2..pos + 2 + name_len];
          let attr_start = pos + 2 + name_len;
          let (attr_end, after_close) = match scan_tag_open_with(&src[attr_start..], None) {
            Ok((_, rest, _)) => {
              let after = src.len() - rest.len();
              (after - 1, after)
            }
            Err(TagOpenError::UnclosedQuote(_)) => {
              let gt = memchr(b'>', &b[attr_start..])?;
              (attr_start + gt, attr_start + gt + 1)
            }
            Err(_) => return None,
          };
          if tag.eq_ignore_ascii_case("template")
            && let Some(saved) = tmpl_ns.pop()
          {
            ns.restore(saved);
          } else if let TagMatch::Hit(pending) = ns.classify_tag(false, tag.as_bytes(), true) {
            ns.apply_ns_pending(pending, false, false);
          } else if !ns.in_foreign()
            && tmpl_ns.is_empty()
            && let Some(hit) = on_tag(false, tag, pos, attr_start, attr_end)
          {
            return Some(hit);
          }
          i = after_close;
        } else {
          let gt = memchr(b'>', &b[pos + 2..])?;
          i = pos + 2 + gt + 1;
        }
      }
      Some(b'!' | b'?') => {
        let len = scan_markup_decl_in(&src[pos..], ns.in_foreign())?;
        i = pos + len;
      }
      Some(c) if c.is_ascii_alphabetic() => {
        let name_len = html_tag_name_len(&src[pos + 1..]);
        let tag = &src[pos + 1..pos + 1 + name_len];
        let attr_start = pos + 1 + name_len;
        let (attrs, rest, self_closing) = scan_tag_open_with(&src[attr_start..], None).ok()?;
        let attr_end = attr_start + attrs.len();
        let after_open = src.len() - rest.len();
        if ns.in_foreign() {
          let pending = ns.classify_tag(true, tag.as_bytes(), true).hit();
          let broke_out = match pending {
            TagPending::BreakoutForeign => true,
            TagPending::ForeignFont => attrs.for_each_html_attr(|name, _| is_foreign_font_breakout_attr(name.as_bytes())),
            _ => false,
          };
          if broke_out {
            ns.pop_foreign();
          } else if !self_closing && tag.eq_ignore_ascii_case("script") {
            let (_, close_end) = find_raw_tag_close(&src[after_open..], tag)?;
            i = after_open + close_end;
            continue;
          } else {
            let attr_matched = pending == TagPending::MathAnnotationXml && is_html_annotation_xml(attrs);
            ns.apply_ns_pending(pending, self_closing, attr_matched);
            i = after_open;
            continue;
          }
        }
        let pending = ns.classify_tag(true, tag.as_bytes(), true).hit();
        if matches!(pending, TagPending::OpenNs(NsFrame::MathMglyph | NsFrame::MathMalignmark)) && !self_closing {
          ns.apply_ns_pending(pending, false, false);
          i = after_open;
          continue;
        }
        if tmpl_ns.is_empty()
          && let Some(hit) = on_tag(true, tag, pos, attr_start, attr_end)
        {
          return Some(hit);
        }
        match pending {
          TagPending::OpenRaw("plaintext") => return None,
          TagPending::OpenRaw(_) => {
            let (_, close_end) = find_raw_tag_close(&src[after_open..], tag)?;
            i = after_open + close_end;
          }
          TagPending::OpenTemplate => {
            tmpl_ns.push(ns.snapshot());
            i = after_open;
          }
          TagPending::OpenNs(_) => {
            ns.apply_ns_pending(pending, self_closing, false);
            i = after_open;
          }
          _ => i = after_open,
        }
      }
      _ => i = pos + 1,
    }
  }
  None
}

pub(crate) trait HtmlRootScanExt {
  fn find_doctype_end(&self) -> usize;
  fn find_head_close(&self) -> Option<usize>;
  fn find_root_open_tags(&self, want_html: bool, want_body: bool) -> (Option<TagAttrSpan>, Option<TagAttrSpan>);
  fn for_each_html_attr<'a>(&'a self, f: impl FnMut(&'a str, Option<&'a str>) -> bool) -> bool;
}
impl HtmlRootScanExt for str {
  /// Returns the byte offset immediately after a leading `<!DOCTYPE ...>` declaration
  /// (skipping leading UTF-8 BOM, ASCII whitespace, and HTML comments), or `0` if none is found.
  fn find_doctype_end(&self) -> usize {
    let mut i = if self.starts_with('\u{feff}') { 3 } else { 0 };
    let b = self.as_bytes();
    loop {
      while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
      }
      let rest = &self[i..];
      if rest.starts_with("<!--") {
        let Some(len) = scan_markup_decl(rest) else { return 0 };
        i += len;
      } else if rest.has_ascii_prefix(b"<!doctype") && rest.as_bytes().get(9).is_some_and(|&c| c.is_ascii_whitespace() || c == b'>') {
        return scan_markup_decl(rest).map_or(0, |len| i + len);
      } else {
        return 0;
      }
    }
  }

  /// Finds the first real `</head>` closing tag in HTML data context, skipping HTML comments,
  /// markup declarations, quoted attribute values, and rawtext/RCDATA elements (`<script>`, `<style>`,
  /// `<textarea>`, `<title>`, `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>`, `<noscript>`, `<plaintext>`).
  fn find_head_close(&self) -> Option<usize> {
    scan_html_data(self, |is_open, tag, pos, _, _| (!is_open && TagFlags::classify(tag).is_head()).then_some(pos))
  }

  /// Finds the attribute spans `(attr_start, attr_end)` of the first real `<html>` and `<body>`
  /// opening tags in HTML data context.
  fn find_root_open_tags(&self, want_html: bool, want_body: bool) -> (Option<TagAttrSpan>, Option<TagAttrSpan>) {
    let (mut html_span, mut body_span) = (None, None);
    let _ = scan_html_data(self, |is_open, tag, _, attr_start, attr_end| {
      if is_open {
        let flags = TagFlags::classify(tag);
        if want_html && html_span.is_none() && flags.is_html() {
          html_span = Some((attr_start, attr_end));
        } else if want_body && body_span.is_none() && flags.is_body() {
          body_span = Some((attr_start, attr_end));
        }
        if (!want_html || html_span.is_some()) && (!want_body || body_span.is_some()) {
          return Some(());
        }
      }
      None
    });
    (html_span, body_span)
  }

  fn for_each_html_attr<'a>(&'a self, mut f: impl FnMut(&'a str, Option<&'a str>) -> bool) -> bool {
    let b = self.as_bytes();
    let mut pos = 0usize;
    while pos < b.len() {
      while pos < b.len() && (b[pos].is_ascii_whitespace() || b[pos] == b'/') {
        pos += 1;
      }
      if pos >= b.len() {
        break;
      }
      match scan_html_attr_with(self, pos, b.len(), |_, _| Ok(Some(1))) {
        Ok(Some(attr)) => {
          let val = attr.val.map(|(_, _, vs, ve)| &self[vs..ve]);
          if f(attr.name, val) {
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
}

type TagAttrSpan = (usize, usize);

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
  t[b' ' as usize] = true;
  t[b'\t' as usize] = true;
  t[b'\n' as usize] = true;
  t[b'\r' as usize] = true;
  t[0x0C] = true;
  t[b'=' as usize] = true;
  t[b'>' as usize] = true;
  t[b'/' as usize] = true;
  t[b'"' as usize] = true;
  t[b'\'' as usize] = true;
  t[b'{' as usize] = true;
  t[b'}' as usize] = true;
  t
};

/// Scans one HTML attribute starting at `start` within `src[..end]`.
///
/// When `{` is encountered inside an attribute value, `on_brace(&src[p..end], is_quoted)` is called:
/// - `Ok(Some(len))` advances past the brace construct by `len` bytes,
/// - `Ok(None)` terminates an unquoted value at `p` (e.g., template block delimiter),
/// - `Err(())` reports [`AttrScanError::UnbalancedBrace`].
#[inline]
pub fn scan_html_attr_with<'a>(src: &'a str, start: usize, end: usize, mut on_brace: impl FnMut(&str, bool) -> Result<Option<usize>, ()>) -> Result<Option<HtmlAttr<'a>>, AttrScanError> {
  let (bytes, mut p) = (src.as_bytes(), start);
  let slice = &bytes[..end];
  while p < slice.len() && !ATTR_NAME_STOP[slice[p] as usize] {
    p += 1;
  }
  if p == start {
    return Ok(None);
  }
  let (name, after_name) = (&src[start..p], p);
  if p >= slice.len() {
    return Ok(Some(HtmlAttr { name, after_name, val: None, next: after_name }));
  }
  if slice[p] != b'=' {
    while p < slice.len() && slice[p].is_ascii_whitespace() {
      p += 1;
    }
    if p >= slice.len() || slice[p] != b'=' {
      return Ok(Some(HtmlAttr { name, after_name, val: None, next: after_name }));
    }
  }
  p += 1;
  if p < slice.len() && slice[p].is_ascii_whitespace() {
    p += 1;
    while p < slice.len() && slice[p].is_ascii_whitespace() {
      p += 1;
    }
  }
  if p >= slice.len() {
    return Err(AttrScanError::MissingValue(p));
  }
  let (val_start, qb) = (p, slice[p]);
  if matches!(qb, b'"' | b'\'') {
    let mut cur = val_start + 1;
    while cur < slice.len() {
      let Some(off) = memchr2(qb, b'{', &slice[cur..]) else {
        return Err(AttrScanError::UnclosedQuote(val_start));
      };
      cur += off;
      if slice[cur] == qb {
        return Ok(Some(HtmlAttr { name, after_name, val: Some((val_start, Some(qb as char), val_start + 1, cur)), next: cur + 1 }));
      }
      match on_brace(&src[cur..end], true) {
        Ok(Some(adv)) => cur += adv,
        Ok(None) => return Err(AttrScanError::UnclosedQuote(val_start)),
        Err(()) => return Err(AttrScanError::UnbalancedBrace(cur)),
      }
    }
    return Err(AttrScanError::UnclosedQuote(val_start));
  }
  let mut cur = val_start;
  while cur < slice.len() {
    while cur < slice.len() && !ATTR_NAME_STOP[slice[cur] as usize] {
      cur += 1;
    }
    if cur >= slice.len() {
      break;
    }
    match slice[cur] {
      b'=' | b'}' => cur += 1,
      b'"' | b'\'' => return Err(AttrScanError::UnquotedQuote(cur)),
      b'/' => {
        if cur + 1 < slice.len() && slice[cur + 1] == b'>' {
          break;
        }
        cur += 1;
      }
      b'{' => match on_brace(&src[cur..end], false) {
        Ok(Some(adv)) => {
          cur += adv;
          if cur >= slice.len() || slice[cur].is_ascii_whitespace() {
            break;
          }
        }
        Ok(None) => break,
        Err(()) => return Err(AttrScanError::UnbalancedBrace(cur)),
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

#[derive(Clone, Copy)]
struct FixedLower<const N: usize> {
  buf: [u8; N],
  len: u8,
  overflow: bool,
}
impl<const N: usize> Default for FixedLower<N> {
  fn default() -> Self {
    Self { buf: [0; N], len: 0, overflow: false }
  }
}
impl<const N: usize> FixedLower<N> {
  fn reset(&mut self) {
    (self.len, self.overflow) = (0, false);
  }
  fn push(&mut self, c: u8) {
    if (self.len as usize) < N {
      self.buf[self.len as usize] = c.to_ascii_lowercase();
      self.len += 1;
    } else {
      self.overflow = true;
    }
  }
  fn valid(&self) -> Option<&[u8]> {
    (!self.overflow).then_some(&self.buf[..self.len as usize])
  }
}

#[derive(Default, Clone, Copy)]
struct TagAttrTrack {
  name: FixedLower<10>,
  val: FixedLower<24>,
  capture_val: bool,
  encoding_seen: bool,
  matched: bool,
}

impl TagAttrTrack {
  fn reset(&mut self) {
    *self = Self::default();
  }
  fn finish_name(&mut self, pending: TagPending) {
    if self.name.len == 0 && !self.name.overflow {
      return;
    }
    if let Some(name) = self.name.valid() {
      match pending {
        TagPending::ForeignFont if is_foreign_font_breakout_attr(name) => self.matched = true,
        TagPending::MathAnnotationXml if !self.encoding_seen && name == b"encoding" => {
          (self.encoding_seen, self.capture_val) = (true, true);
          self.val.reset();
        }
        _ => {}
      }
    }
    self.name.reset();
  }
  fn push_val_slice(&mut self, seg: &[u8]) {
    if self.capture_val {
      for &c in seg {
        self.val.push(c);
      }
    }
  }
  fn finish_val(&mut self) {
    if self.capture_val {
      if self.val.valid().is_some_and(is_html_annotation_encoding) {
        self.matched = true;
      }
      self.capture_val = false;
      self.val.reset();
    }
  }
  fn step_unquoted(&mut self, prev_st: u8, next_st: u8, c: u8, pending: TagPending) {
    if prev_st == 2 && next_st != 2 {
      self.finish_name(pending);
    }
    if prev_st == 5 && next_st != 5 {
      self.finish_val();
    }
    if prev_st == 3 && next_st != 4 {
      self.capture_val = false;
    }
    match next_st {
      2 => self.name.push(c),
      5 if self.capture_val => self.val.push(c),
      _ => {}
    }
  }
  fn finish(&mut self, pending: TagPending) -> bool {
    self.finish_name(pending);
    self.finish_val();
    self.matched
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

fn scan_tag_unquoted(b: &[u8], mut i: usize, st: &mut u8, track: Option<(TagPending, &mut TagAttrTrack)>) -> TagScanStop {
  let Some((pending, t)) = track else {
    return scan_tag_unquoted_kernel::<true, false>(b, i, st);
  };
  while i < b.len() {
    let prev = *st;
    let next = match b[i] {
      b'>' => return TagScanStop::Gt(i, prev == 6),
      b'<' => return TagScanStop::Lt(i),
      c @ (b'"' | b'\'') if prev == 4 => return TagScanStop::Quote(i, c),
      b'/' if prev <= 3 => 6,
      c => step_tag_attr_state(prev, c),
    };
    *st = next;
    t.step_unquoted(prev, next, b[i], pending);
    i += 1;
  }
  TagScanStop::Eof
}

fn match_tag_prefix(cand: &[u8], pre: &[u8], tag: &[u8]) -> Option<bool> {
  let total = pre.len() + tag.len();
  let n = cand.len().min(total);
  let p = n.min(pre.len());
  if cand[..p] != pre[..p] || !cand[p..n].eq_ignore_ascii_case(&tag[..n - p]) {
    return None;
  }
  if cand.len() <= total { Some(false) } else { is_boundary_byte(cand[total]).then_some(true) }
}

fn match_exact(cand: &[u8], target: &[u8]) -> Option<bool> {
  let n = cand.len().min(target.len());
  (cand[..n] == target[..n]).then_some(cand.len() >= target.len())
}

fn advance(s: &str, i: usize, delim: u8, out: &mut String) -> Option<(usize, bool)> {
  let b = s.as_bytes();
  let Some(rel) = memchr2(b'<', delim, &b[i..]) else {
    out.push_str(&s[i..]);
    return None;
  };
  let pos = i + rel;
  out.push_str(&s[i..pos]);
  Some((pos, b[pos] == delim))
}

#[inline(always)]
const fn is_special_open_prefix(b1: u8, b2: u8) -> bool {
  matches!((b1 | 0x20, b2 | 0x20), (b't', b'e' | b'i') | (b's', b'v' | b't' | b'c') | (b'm', b'a') | (b'x', b'm') | (b'i', b'f') | (b'n', b'o') | (b'p', b'l'))
}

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

impl Default for TemplateScanState {
  fn default() -> Self {
    Self { depth: 0, ns: NsStack::default(), raw_tag: None, script_esc: ScriptEsc::NONE, mode: ScanMode::Data, attr_track: TagAttrTrack::default(), buf: [0; SCAN_BUF_CAP], buf_len: 0 }
  }
}

pub(crate) trait TemplateScanOps {
  fn in_foreign(&self) -> bool;
  fn is_html_data(&self) -> bool;
  fn is_root_html_data(&self) -> bool;
  fn can_emit_plain_text(&self) -> bool;
  fn flush(&mut self, out: &mut String);
  fn finish(&mut self, out: &mut String);
  fn push_raw(&mut self, s: &str, out: &mut String);
}

impl TemplateScanOps for TemplateScanState {
  #[inline]
  fn in_foreign(&self) -> bool {
    self.ns.in_foreign()
  }
  #[inline]
  fn is_html_data(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && !self.in_foreign()
  }
  #[inline]
  fn is_root_html_data(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && self.ns.is_root()
  }
  #[inline]
  fn can_emit_plain_text(&self) -> bool {
    self.mode == ScanMode::Data && !self.script_esc.is_active()
  }
  #[inline]
  fn flush(&mut self, out: &mut String) {
    self.flush_inner(out);
  }
  #[inline]
  fn finish(&mut self, out: &mut String) {
    self.finish_inner(out);
  }
  #[inline]
  fn push_raw(&mut self, s: &str, out: &mut String) {
    self.push_raw_inner(s, out);
  }
}

impl TemplateScanState {
  fn step_script_esc(&mut self, bytes: &[u8]) {
    if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc.is_active() {
      self.script_esc.step(bytes);
    }
  }
  fn flush_inner(&mut self, out: &mut String) {
    let n = self.buf_len as usize;
    if n == 0 {
      return;
    }
    let buf = self.buf;
    let slice = &buf[..n];
    self.buf_len = 0;
    self.step_script_esc(slice);
    let text = std::str::from_utf8(slice).map_or_else(|_| String::from_utf8_lossy(slice), Cow::Borrowed);
    if let Some(rest) = text.strip_prefix('<') {
      out.extend(["&lt;", rest]);
    } else {
      out.push_str(&text);
    }
  }
  fn finish_inner(&mut self, out: &mut String) {
    self.flush(out);
    match self.mode {
      ScanMode::Data => {}
      ScanMode::Tag(st, q, p) => {
        if q != 0 {
          out.push(q as char);
        }
        out.push('>');
        self.finish_tag(p, st == 6 && q == 0);
      }
      ScanMode::Comment(c) => out.push_str(c.close_suffix()),
      ScanMode::BogusDecl => out.push('>'),
      ScanMode::Cdata(cd) => out.push_str(cd.close_suffix()),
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
    while self.depth > 0 {
      out.push_str("</template>");
      self.depth -= 1;
    }
  }
  fn classify(&self, cand: &[u8]) -> Classify {
    let mut partial = false;
    let mut check = |pre: &[u8], name: &[u8], exact: bool, kind: TokKind| {
      let (res, len) = if exact { (match_exact(cand, pre), pre.len()) } else { (match_tag_prefix(cand, pre, name), pre.len() + name.len()) };
      match res {
        Some(true) => Some(Classify::Match(kind, len)),
        Some(false) => {
          partial = true;
          None
        }
        None => None,
      }
    };
    if let Some(m) = check(b"</", b"template", false, TokKind::CloseTemplate) {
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
    let foreign = self.in_foreign();
    if let Some(m) = check(b"<!--", b"", true, TokKind::Comment).or_else(|| foreign.then(|| check(b"<![CDATA[", b"", true, TokKind::Cdata)).flatten()) {
      return m;
    }
    if partial {
      return Classify::Partial;
    }
    match cand.get(1).copied() {
      Some(b'/') => {
        let end = 2 + cand[2..].iter().take_while(|&&c| !is_boundary_byte(c)).count();
        let complete = end < cand.len();
        if complete || cand.len() < SCAN_LOOKAHEAD {
          match self.ns.classify_tag(false, &cand[2..end], complete) {
            TagMatch::Hit(pending) => return Classify::Match(TokKind::Tag(pending), end),
            TagMatch::Partial => return Classify::Partial,
            TagMatch::None => {}
          }
        }
        Classify::None
      }
      Some(b'!' | b'?') => Classify::Match(TokKind::BogusDecl, 2),
      Some(b) if b.is_ascii_alphabetic() => {
        let end = 1 + cand[1..].iter().take_while(|&&c| !is_boundary_byte(c)).count();
        let complete = end < cand.len();
        if complete || cand.len() < SCAN_LOOKAHEAD {
          match self.ns.classify_tag(true, &cand[1..end], complete) {
            TagMatch::Hit(pending) => return Classify::Match(TokKind::Tag(pending), end),
            TagMatch::Partial => return Classify::Partial,
            TagMatch::None => {}
          }
        }
        Classify::Match(TokKind::GenericTag, 2)
      }
      _ => Classify::None,
    }
  }
  fn apply_match(&mut self, kind: TokKind, tok: &str, out: &mut String) {
    match kind {
      TokKind::CloseTemplate if self.is_html_data() && self.depth > 0 => {
        self.depth -= 1;
        out.push_str(tok);
        self.mode = ScanMode::Tag(1, 0, TagPending::None);
      }
      TokKind::CloseTemplate | TokKind::Tag(TagPending::OpenRaw("plaintext")) => out.extend(["&lt;", &tok[1..]]),
      _ => {
        out.push_str(tok);
        match kind {
          TokKind::Tag(p) => {
            if p.tracks_attrs() {
              self.attr_track.reset();
            }
            self.mode = ScanMode::Tag(1, 0, p);
          }
          TokKind::ScriptEsc(v) => self.script_esc = v,
          TokKind::Comment if self.raw_tag == Some("script") => self.script_esc = ScriptEsc::COMMENT_START,
          TokKind::Comment => self.mode = ScanMode::Comment(CommentState::default()),
          TokKind::Cdata => self.mode = ScanMode::Cdata(CdataState(0)),
          TokKind::BogusDecl => self.mode = ScanMode::BogusDecl,
          TokKind::GenericTag => self.mode = ScanMode::Tag(0, 0, TagPending::None),
          TokKind::CloseTemplate => {}
        }
      }
    }
  }
  fn finish_tag(&mut self, pending: TagPending, self_closing: bool) {
    self.mode = ScanMode::Data;
    match pending {
      TagPending::OpenTemplate => self.depth += 1,
      TagPending::OpenRaw(rt) => (self.raw_tag, self.script_esc) = (Some(rt), ScriptEsc::NONE),
      TagPending::CloseRaw => (self.raw_tag, self.script_esc) = (None, ScriptEsc::NONE),
      p => {
        let attr_matched = p.tracks_attrs() && self.attr_track.finish(p);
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
    let res = advance(s, i, delim, out);
    let seg = &b[i..res.map_or(b.len(), |(pos, _)| pos)];
    match &mut self.mode {
      ScanMode::Data => self.script_esc.step(seg),
      ScanMode::Comment(c) => c.step(seg),
      ScanMode::Cdata(cd) => cd.step(seg),
      ScanMode::Tag(_, q, p) if *q != 0 && p.tracks_attrs() => self.attr_track.push_val_slice(seg),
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
        ScanMode::Comment(c) => c.reset_body(),
        ScanMode::Cdata(cd) => cd.0 = 0,
        ScanMode::Tag(_, q, p) if *q != 0 && p.tracks_attrs() => self.attr_track.push_val_slice(b"<"),
        _ => {}
      }
      self.scan_lt(s, pos, out)
    }
  }
  fn push_raw_inner(&mut self, s: &str, out: &mut String) {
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
            let b1 = b[pos + 1];
            let b2 = b[pos + 2];
            if b1 == b'/' && (b2 | 0x20) != b't' {
              i = pos + 2;
              continue;
            }
            if b1.is_ascii_alphabetic() && !is_special_open_prefix(b1, b2) {
              let mut st = 0u8;
              if let TagScanStop::Gt(gt, _) = scan_tag_unquoted_kernel::<true, false>(b, pos + 2, &mut st) {
                i = gt + 1;
                continue;
              }
            }
          }
          if copy_start < pos {
            out.push_str(&s[copy_start..pos]);
          }
          let Some(n) = self.scan_lt(s, pos, out) else { return };
          i = n;
          copy_start = n;
        }
        ScanMode::Tag(mut st, 0, p) => {
          let stop = scan_tag_unquoted(b, i, &mut st, p.tracks_attrs().then_some((p, &mut self.attr_track)));
          match stop {
            TagScanStop::Gt(pos, self_closing) => {
              out.push_str(&s[i..=pos]);
              self.finish_tag(p, self_closing);
              i = pos + 1;
              copy_start = i;
            }
            TagScanStop::Lt(pos) => {
              out.push_str(&s[i..pos]);
              self.mode = ScanMode::Tag(if st == 6 { 1 } else { st }, 0, p);
              let Some(n) = self.scan_lt(s, pos, out) else { return };
              i = n;
              copy_start = n;
            }
            TagScanStop::Quote(pos, c) => {
              out.push_str(&s[i..=pos]);
              self.mode = ScanMode::Tag(1, c, p);
              i = pos + 1;
              copy_start = i;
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
          i = n;
          copy_start = n;
        }
      }
    }
    if copy_start < b.len() {
      out.push_str(&s[copy_start..]);
    }
  }
}
