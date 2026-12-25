use crate::{
  escape::{first_mask_offset, has_zero_byte},
  sanitize::{classify_tag, has_ascii_prefix, is_boundary_byte, is_tag_match, lower_ascii},
};
use memchr::{memchr, memchr2, memchr3};
use std::{borrow::Cow, prelude::v1::*};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NsFrame {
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
  pub(crate) const fn is_foreign(self) -> bool {
    matches!(self, Self::Svg | Self::Math | Self::MathMglyph | Self::MathMalignmark)
  }
  pub(crate) const fn is_math_text_ip(self) -> bool {
    matches!(self, Self::MathMi | Self::MathMo | Self::MathMn | Self::MathMs | Self::MathMtext)
  }
  pub(crate) const fn is_math_ns(self) -> bool {
    matches!(self, Self::Math | Self::MathMglyph | Self::MathMalignmark | Self::MathAnnotationXml | Self::MathMi | Self::MathMo | Self::MathMn | Self::MathMs | Self::MathMtext)
  }
  pub(crate) const fn tag_bytes(self) -> &'static [u8] {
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

pub(crate) const FOREIGN_BREAKOUT_TAGS: &[&[u8]] = &[
  b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
  b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
];
pub(crate) const SVG_INTEGRATION_POINTS: &[NsFrame] = &[NsFrame::SvgForeignObject, NsFrame::SvgDesc, NsFrame::SvgTitle];
pub(crate) const MATH_INTEGRATION_POINTS: &[NsFrame] = &[NsFrame::MathMi, NsFrame::MathMo, NsFrame::MathMn, NsFrame::MathMs, NsFrame::MathMtext];
const NS_STACK_CAP: usize = 64;

pub(crate) struct NsStack {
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
  pub(crate) fn top(&self) -> Option<NsFrame> {
    self.len.checked_sub(1).map(|i| self.stack[i as usize])
  }
  #[inline]
  pub(crate) fn in_foreign(&self) -> bool {
    self.overflow > 0 || self.top().is_some_and(NsFrame::is_foreign)
  }
  #[inline]
  pub(crate) fn is_root(&self) -> bool {
    self.len == 0 && self.overflow == 0
  }
  #[inline]
  pub(crate) fn has_overflow(&self) -> bool {
    self.overflow > 0
  }
  #[inline]
  pub(crate) fn snapshot(&self) -> (u8, usize) {
    (self.len, self.overflow)
  }
  #[inline]
  pub(crate) fn restore(&mut self, (len, overflow): (u8, usize)) {
    self.len = self.len.min(len);
    self.overflow = self.overflow.min(overflow);
  }
  pub(crate) fn push(&mut self, frame: NsFrame) {
    let len = self.len as usize;
    if self.overflow == 0 && len < NS_STACK_CAP {
      self.stack[len] = frame;
      self.len += 1;
    } else if frame.is_foreign() {
      self.overflow = self.overflow.saturating_add(1);
    }
  }
  pub(crate) fn pop(&mut self, frame: NsFrame) {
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
  pub(crate) fn pop_foreign(&mut self) {
    self.overflow = 0;
    while self.top().is_some_and(NsFrame::is_foreign) {
      self.len -= 1;
    }
  }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScriptEsc(u8);

impl ScriptEsc {
  pub(crate) const NONE: Self = Self(0);
  pub(crate) const COMMENT_START: Self = Self(1);
  pub(crate) const ESCAPED: Self = Self(3);
  pub(crate) const DOUBLE: Self = Self(6);
  pub(crate) const fn is_active(self) -> bool {
    self.0 > 0
  }
  pub(crate) const fn is_double(self) -> bool {
    self.0 >= 6
  }
  pub(crate) fn step(&mut self, bytes: &[u8]) {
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
  pub(crate) fn on_gt(&mut self) {
    self.0 = match self.0 {
      1 | 2 | 5 | 8 => 0,
      6.. => 6,
      _ => 3,
    };
  }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CommentState(u8, u8);

impl CommentState {
  pub(crate) fn reset_body(&mut self) {
    (self.0, self.1) = (2, 0);
  }
  pub(crate) fn step(&mut self, bytes: &[u8]) {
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
  pub(crate) fn on_gt(&mut self) -> bool {
    self.0 < 2 || self.1 >= 2 || {
      self.reset_body();
      false
    }
  }
  pub(crate) const fn close_suffix(self) -> &'static str {
    ["-->", "->", ">"][if self.1 >= 2 { 2 } else { self.1 as usize }]
  }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CdataState(pub(crate) u8);

impl CdataState {
  pub(crate) fn step(&mut self, bytes: &[u8]) {
    if bytes.len() > 2 {
      self.0 = 0;
    }
    for &c in bytes.get(bytes.len().saturating_sub(2)..).unwrap_or(bytes) {
      self.0 = if c == b']' { (self.0 + 1).min(2) } else { 0 };
    }
  }
  pub(crate) fn on_gt(&mut self) -> bool {
    self.0 >= 2 || {
      self.0 = 0;
      false
    }
  }
  pub(crate) const fn close_suffix(self) -> &'static str {
    ["]]>", "]>", ">"][if self.0 >= 2 { 2 } else { self.0 as usize }]
  }
}

#[inline]
pub(crate) fn step_tag_attr_state(st: u8, c: u8) -> u8 {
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
    let mut hit = None;
    for (ci, chunk) in chunks.iter().enumerate() {
      let m = swar_brace_mask(u64::from_le_bytes(*chunk));
      if m != 0 {
        hit = Some(i + (ci << 3) + first_mask_offset(m));
        break;
      }
    }
    if let Some(pos) = hit {
      match bytes[pos] {
        b'{' => {
          depth += 1;
          i = pos + 1;
        }
        b'}' => {
          if depth == 0 {
            return Some(pos);
          }
          depth -= 1;
          i = pos + 1;
        }
        q => {
          i = skip_quoted_string(bytes, q, pos + 1)?;
        }
      }
      continue;
    }
    let base = i + (chunks.len() << 3);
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

pub(crate) enum TagScanStop {
  Gt(usize, bool),
  Quote(usize, u8),
  Lt(usize),
  Brace(usize),
  Eof,
}

#[inline(always)]
pub(crate) fn scan_tag_unquoted_kernel<const STOP_LT: bool, const STOP_BRACE: bool>(b: &[u8], mut p: usize, st: &mut u8) -> TagScanStop {
  while p < b.len() {
    if *st == 4 {
      while p < b.len() && b[p].is_ascii_whitespace() {
        p += 1;
      }
      if p >= b.len() {
        return TagScanStop::Eof;
      }
      match b[p] {
        b'>' => return TagScanStop::Gt(p, false),
        b'<' if STOP_LT => return TagScanStop::Lt(p),
        b'{' if STOP_BRACE => return TagScanStop::Brace(p),
        c @ (b'"' | b'\'') => {
          let closed = if STOP_LT { memchr2(b'<', c, &b[p + 1..]).filter(|&rel| b[p + 1 + rel] == c) } else { memchr(c, &b[p + 1..]) };
          if let Some(q_rel) = closed {
            *st = 1;
            p += q_rel + 2;
            continue;
          }
          return TagScanStop::Quote(p, c);
        }
        _ => {
          *st = 5;
          p += 1;
        }
      }
      continue;
    }
    let rel = if STOP_LT {
      memchr3(b'>', b'<', b'=', &b[p..])
    } else if STOP_BRACE {
      memchr3(b'>', b'=', b'{', &b[p..])
    } else {
      memchr2(b'>', b'=', &b[p..])
    };
    let Some(rel) = rel else {
      if STOP_LT {
        *st = advance_tag_state_no_eq(*st, &b[p..]);
      }
      return TagScanStop::Eof;
    };
    let pos = p + rel;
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
        *st = if matches!(*st, 1..=3) && pos > p && !b[pos - 1].is_ascii_whitespace() && b[pos - 1] != b'/' { 4 } else { step_tag_attr_state(advance_tag_state_no_eq(*st, &b[p..pos]), b'=') };
        p = pos + 1;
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

fn decode_named_entity(ent: &str) -> Option<char> {
  match lower_ascii(ent, &mut [0; 16])? {
    b"amp" => Some('&'),
    b"lt" => Some('<'),
    b"gt" => Some('>'),
    b"quot" => Some('"'),
    b"apos" => Some('\''),
    b"colon" => Some(':'),
    b"tab" => Some('\t'),
    b"newline" => Some('\n'),
    b"sol" => Some('/'),
    b"bsol" => Some('\\'),
    _ => None,
  }
}

/// Decodes HTML numeric character references and common named entities.
pub fn decode_entities(s: &str) -> Cow<'_, str> {
  let Some(first) = memchr(b'&', s.as_bytes()) else {
    return Cow::Borrowed(s);
  };
  let mut out = String::with_capacity(s.len());
  out.push_str(&s[..first]);
  let mut r = &s[first + 1..];
  loop {
    let rb = r.as_bytes();
    if let Some(n) = r.strip_prefix('#') {
      let (rad, d) = n.strip_prefix(['x', 'X']).map_or((10, n), |h| (16, h));
      let k = d.bytes().take_while(|b| b.is_ascii_digit() || (rad == 16 && b.is_ascii_hexdigit())).count();
      if k > 0 {
        out.push(u32::from_str_radix(&d[..k], rad).ok().filter(|&v| v > 0).and_then(char::from_u32).unwrap_or('\u{FFFD}'));
        r = d[k..].strip_prefix(';').unwrap_or(&d[k..]);
      } else {
        out.push('&');
      }
    } else if let Some((e, c)) = rb[..rb.len().min(8)].iter().position(|&b| b == b';').and_then(|e| decode_named_entity(&r[..e]).map(|ch| (e, ch))) {
      out.push(c);
      r = &r[e + 1..];
    } else {
      out.push('&');
    }
    let Some(i) = memchr(b'&', r.as_bytes()) else {
      out.push_str(r);
      break;
    };
    out.push_str(&r[..i]);
    r = &r[i + 1..];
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
  if !(if exact { rest.starts_with(tag) } else { has_ascii_prefix(rest, tag.as_bytes()) }) {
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
      if is_tag_match(&src[pos..], "</", b"script", false) {
        (esc, i) = (ScriptEsc::ESCAPED, pos + 8);
      } else {
        esc.step(b"<");
        i = pos + 1;
      }
    } else {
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
    }
  }
  None
}

fn attrs_match(attrs: &str, mut f: impl FnMut(&str, Option<&str>) -> bool) -> bool {
  let b = attrs.as_bytes();
  let mut pos = 0usize;
  while pos < b.len() {
    while pos < b.len() && (b[pos].is_ascii_whitespace() || b[pos] == b'/') {
      pos += 1;
    }
    if pos >= b.len() {
      break;
    }
    match scan_html_attr_with(attrs, pos, b.len(), |_, _| Ok(Some(1))) {
      Ok(Some(attr)) => {
        let val = attr.val.map(|(_, _, vs, ve)| &attrs[vs..ve]);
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

fn is_foreign_breakout_start(tag: &str, attrs: &str) -> bool {
  if tag.eq_ignore_ascii_case("font") {
    return attrs_match(attrs, |name, _| name.eq_ignore_ascii_case("color") || name.eq_ignore_ascii_case("face") || name.eq_ignore_ascii_case("size"));
  }
  let mut buf = [0; 16];
  let Some(low) = lower_ascii(tag, &mut buf) else { return false };
  FOREIGN_BREAKOUT_TAGS.contains(&low)
}

fn is_html_annotation_xml(attrs: &str) -> bool {
  let mut encoding_seen = false;
  attrs_match(attrs, |name, val| {
    if !encoding_seen && name.eq_ignore_ascii_case("encoding") {
      encoding_seen = true;
      return val.is_some_and(|v| v.eq_ignore_ascii_case("text/html") || v.eq_ignore_ascii_case("application/xhtml+xml"));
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
          } else if ns.in_foreign() {
            if tag.eq_ignore_ascii_case("svg") {
              ns.pop(NsFrame::Svg);
            } else if tag.eq_ignore_ascii_case("math") {
              ns.pop(NsFrame::Math);
            } else if tag.eq_ignore_ascii_case("br") || tag.eq_ignore_ascii_case("p") {
              ns.pop_foreign();
            } else if !ns.has_overflow()
              && let Some(top @ (NsFrame::MathMglyph | NsFrame::MathMalignmark)) = ns.top()
            {
              if tag.as_bytes().eq_ignore_ascii_case(top.tag_bytes()) {
                ns.pop(top);
              } else if let Some(&ip) = MATH_INTEGRATION_POINTS.iter().find(|f| tag.as_bytes().eq_ignore_ascii_case(f.tag_bytes())) {
                ns.pop(ip);
              }
            }
          } else if let Some(top) = ns.top()
            && !top.is_foreign()
            && tag.as_bytes().eq_ignore_ascii_case(top.tag_bytes())
          {
            ns.pop(top);
          } else if tmpl_ns.is_empty()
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
          if is_foreign_breakout_start(tag, attrs) {
            ns.pop_foreign();
          } else if !self_closing && tag.eq_ignore_ascii_case("script") {
            let (_, close_end) = find_raw_tag_close(&src[after_open..], tag)?;
            i = after_open + close_end;
            continue;
          } else {
            if !self_closing {
              let top = ns.top();
              if tag.eq_ignore_ascii_case("svg") && top == Some(NsFrame::Svg) {
                ns.push(NsFrame::Svg);
              } else if tag.eq_ignore_ascii_case("math") && top == Some(NsFrame::Math) {
                ns.push(NsFrame::Math);
              } else if !ns.has_overflow() {
                if top == Some(NsFrame::Math) && tag.eq_ignore_ascii_case("annotation-xml") {
                  if is_html_annotation_xml(attrs) {
                    ns.push(NsFrame::MathAnnotationXml);
                  }
                } else {
                  let ips = match top {
                    Some(NsFrame::Svg) => SVG_INTEGRATION_POINTS,
                    Some(NsFrame::Math) => MATH_INTEGRATION_POINTS,
                    _ => &[],
                  };
                  if let Some(&ip) = ips.iter().find(|f| tag.as_bytes().eq_ignore_ascii_case(f.tag_bytes())) {
                    ns.push(ip);
                  }
                }
              }
            }
            i = after_open;
            continue;
          }
        }
        if let Some(top) = ns.top()
          && top.is_math_text_ip()
        {
          if !self_closing && tag.eq_ignore_ascii_case("mglyph") {
            ns.push(NsFrame::MathMglyph);
            i = after_open;
            continue;
          }
          if !self_closing && tag.eq_ignore_ascii_case("malignmark") {
            ns.push(NsFrame::MathMalignmark);
            i = after_open;
            continue;
          }
        }
        if tmpl_ns.is_empty()
          && let Some(hit) = on_tag(true, tag, pos, attr_start, attr_end)
        {
          return Some(hit);
        }
        let flags = classify_tag(tag);
        if flags.is_special_tmpl() {
          if flags.is_rawtext_or_rcdata() {
            if flags.is_plaintext() {
              return None;
            }
            let (_, close_end) = find_raw_tag_close(&src[after_open..], tag)?;
            i = after_open + close_end;
          } else if tag.eq_ignore_ascii_case("template") {
            tmpl_ns.push(ns.snapshot());
            i = after_open;
          } else if !self_closing {
            if tag.eq_ignore_ascii_case("svg") {
              ns.push(NsFrame::Svg);
            } else if tag.eq_ignore_ascii_case("math") {
              ns.push(NsFrame::Math);
            }
            i = after_open;
          } else {
            i = after_open;
          }
        } else {
          i = after_open;
        }
      }
      _ => i = pos + 1,
    }
  }
  None
}

/// Returns the byte offset immediately after a leading `<!DOCTYPE ...>` declaration
/// (skipping leading UTF-8 BOM, ASCII whitespace, and HTML comments), or `0` if none is found.
pub(crate) fn find_doctype_end(src: &str) -> usize {
  let mut i = if src.starts_with('\u{feff}') { 3 } else { 0 };
  let b = src.as_bytes();
  loop {
    while i < b.len() && b[i].is_ascii_whitespace() {
      i += 1;
    }
    let rest = &src[i..];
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

/// Finds the first real `</head>` closing tag in HTML data context, skipping HTML comments,
/// markup declarations, quoted attribute values, and rawtext/RCDATA elements (`<script>`, `<style>`,
/// `<textarea>`, `<title>`, `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>`, `<noscript>`, `<plaintext>`).
pub(crate) fn find_head_close(src: &str) -> Option<usize> {
  scan_html_data(src, |is_open, tag, pos, _, _| (!is_open && classify_tag(tag).is_head()).then_some(pos))
}

pub(crate) type TagAttrSpan = (usize, usize);

/// Finds the attribute spans `(attr_start, attr_end)` of the first real `<html>` and `<body>`
/// opening tags in HTML data context.
pub(crate) fn find_root_open_tags(src: &str, want_html: bool, want_body: bool) -> (Option<TagAttrSpan>, Option<TagAttrSpan>) {
  let (mut html_span, mut body_span) = (None, None);
  let _ = scan_html_data(src, |is_open, tag, _, attr_start, attr_end| {
    if is_open {
      let flags = classify_tag(tag);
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
