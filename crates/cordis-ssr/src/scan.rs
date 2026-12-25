use crate::{
  escape::{first_mask_offset, has_zero_byte, splat},
  sanitize::{has_ascii_prefix, is_boundary_byte, is_rawtext_or_rcdata_tag, is_tag_match, lower_ascii},
};
use memchr::{memchr, memchr2, memchr3};
use std::{borrow::Cow, prelude::v1::*};

#[inline(always)]
pub(crate) fn find_byte_fast(a: u8, hay: &[u8]) -> Option<usize> {
  let sa = splat(a);
  let limit = hay.len().min(32);
  let (chunks, _) = hay[..limit].as_chunks::<8>();
  let mut off = 0usize;
  for chunk in chunks {
    let m = has_zero_byte(u64::from_le_bytes(*chunk) ^ sa);
    if m != 0 {
      return Some(off + first_mask_offset(m));
    }
    off += 8;
  }
  if hay.len() <= 32 {
    for (j, &c) in hay[off..].iter().enumerate() {
      if c == a {
        return Some(off + j);
      }
    }
    None
  } else {
    memchr(a, &hay[off..]).map(|r| off + r)
  }
}

#[inline(always)]
pub(crate) fn find_byte2_fast(a: u8, b: u8, hay: &[u8]) -> Option<usize> {
  let (sa, sb) = (splat(a), splat(b));
  let limit = hay.len().min(32);
  let (chunks, _) = hay[..limit].as_chunks::<8>();
  let mut off = 0usize;
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let m = has_zero_byte(w ^ sa) | has_zero_byte(w ^ sb);
    if m != 0 {
      return Some(off + first_mask_offset(m));
    }
    off += 8;
  }
  if hay.len() <= 32 {
    for (j, &c) in hay[off..].iter().enumerate() {
      if c == a || c == b {
        return Some(off + j);
      }
    }
    None
  } else {
    memchr2(a, b, &hay[off..]).map(|r| off + r)
  }
}

#[inline(always)]
pub(crate) fn find_byte3_fast(a: u8, b: u8, c: u8, hay: &[u8]) -> Option<usize> {
  let (sa, sb, sc) = (splat(a), splat(b), splat(c));
  let limit = hay.len().min(32);
  let (chunks, _) = hay[..limit].as_chunks::<8>();
  let mut off = 0usize;
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let m = has_zero_byte(w ^ sa) | has_zero_byte(w ^ sb) | has_zero_byte(w ^ sc);
    if m != 0 {
      return Some(off + first_mask_offset(m));
    }
    off += 8;
  }
  if hay.len() <= 32 {
    for (j, &ch) in hay[off..].iter().enumerate() {
      if ch == a || ch == b || ch == c {
        return Some(off + j);
      }
    }
    None
  } else {
    memchr3(a, b, c, &hay[off..]).map(|r| off + r)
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
pub(crate) fn is_self_closing_before_gt(st: u8, seg: &[u8]) -> bool {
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
pub(crate) fn advance_tag_state_no_eq(mut st: u8, mut seg: &[u8]) -> u8 {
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
    let off = find_byte2_fast(q, b'\\', &bytes[cur..])?;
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
  while p < b.len() {
    if st == 4 {
      while p < b.len() && b[p].is_ascii_whitespace() {
        p += 1;
      }
      if p >= b.len() {
        return Err(TagOpenError::UnclosedTag);
      }
      match b[p] {
        b'>' => return Ok((&s[..p], &s[p + 1..], false)),
        c @ (b'"' | b'\'') => {
          p = p + memchr(c, &b[p + 1..]).ok_or(TagOpenError::UnclosedQuote(p))? + 2;
          st = 1;
        }
        b'{' if HAS_BRACE => {
          let Some(hook) = brace_hook else { unreachable!() };
          p += 2 + hook(&s[p + 1..]).ok_or(TagOpenError::UnbalancedBrace(p))?;
          st = 1;
        }
        _ => {
          st = 5;
          p += 1;
        }
      }
      continue;
    }
    let rel = if HAS_BRACE { memchr3(b'>', b'=', b'{', &b[p..]) } else { memchr2(b'>', b'=', &b[p..]) }.ok_or(TagOpenError::UnclosedTag)?;
    let pos = p + rel;
    match b[pos] {
      b'>' => {
        let self_closing = if pos > p && b[pos - 1] != b'/' { false } else { is_self_closing_before_gt(st, &b[p..pos]) };
        let end = if self_closing { pos - 1 } else { pos };
        return Ok((&s[..end], &s[pos + 1..], self_closing));
      }
      b'{' if HAS_BRACE => {
        let Some(hook) = brace_hook else { unreachable!() };
        p = pos + 2 + hook(&s[pos + 1..]).ok_or(TagOpenError::UnbalancedBrace(pos))?;
        st = 1;
      }
      _ => {
        st = if matches!(st, 1..=3) && pos > p && !b[pos - 1].is_ascii_whitespace() && b[pos - 1] != b'/' { 4 } else { step_tag_attr_state(advance_tag_state_no_eq(st, &b[p..pos]), b'=') };
        p = pos + 1;
        if st == 4 {
          match b.get(p) {
            Some(&c @ (b'"' | b'\'')) => {
              p = p + memchr(c, &b[p + 1..]).ok_or(TagOpenError::UnclosedQuote(p))? + 2;
              st = 1;
            }
            Some(&b'{') if HAS_BRACE => {
              let Some(hook) = brace_hook else { unreachable!() };
              p += 2 + hook(&s[p + 1..]).ok_or(TagOpenError::UnbalancedBrace(p))?;
              st = 1;
            }
            Some(&b'>') => return Ok((&s[..p], &s[p + 1..], false)),
            Some(&ch) if !ch.is_ascii_whitespace() => {
              st = 5;
              p += 1;
              if b.get(p) == Some(&b'>') {
                return Ok((&s[..p], &s[p + 1..], false));
              }
            }
            _ => {}
          }
        }
      }
    }
  }
  Err(TagOpenError::UnclosedTag)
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

/// Scans an HTML markup declaration (`<!...>` or `<?...>`, including comments and CDATA) starting at `<`.
pub fn scan_markup_decl(src: &str) -> Option<usize> {
  let r = src.strip_prefix('<')?;
  if let Some(after) = r.strip_prefix("!--") {
    let mut st = CommentState::default();
    scan_gt_state(after.as_bytes(), |seg| {
      st.step(seg);
      st.on_gt()
    })
    .map(|n| 4 + n)
  } else if let Some(after) = r.strip_prefix("![CDATA[") {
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

/// Decodes HTML numeric character references and common named entities.
pub fn decode_entities(s: &str) -> Cow<'_, str> {
  let Some(first) = find_byte_fast(b'&', s.as_bytes()) else {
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
    } else {
      let end = rb[..rb.len().min(8)].iter().position(|&b| b == b';');
      let decoded = end.and_then(|e| {
        let ent = &rb[..e];
        let c = match ent {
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
          _ => lower_ascii(&r[..e], &mut [0; 16]).and_then(|l| match l {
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
          }),
        };
        c.map(|ch| (e, ch))
      });
      if let Some((e, c)) = decoded {
        out.push(c);
        r = &r[e + 1..];
      } else {
        out.push('&');
      }
    }
    let Some(i) = find_byte_fast(b'&', r.as_bytes()) else {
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

/// Finds the first real `</head>` closing tag in HTML data context, skipping HTML comments,
/// markup declarations, quoted attribute values, and rawtext/RCDATA elements (`<script>`, `<style>`,
/// `<textarea>`, `<title>`, `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>`, `<noscript>`, `<plaintext>`).
pub(crate) fn find_head_close(src: &str) -> Option<usize> {
  let b = src.as_bytes();
  let mut i = 0usize;
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let pos = i + rel;
    match b.get(pos + 1).copied() {
      Some(b'/') => match scan_close_tag_inner(&src[pos..], "head", false) {
        CloseTagScan::Matched(_) => return Some(pos),
        CloseTagScan::NoGt => return None,
        CloseTagScan::NoMatch => {
          if b.get(pos + 2).is_some_and(u8::is_ascii_alphabetic) {
            let (_, rest, _) = scan_tag_open_with(&src[pos + 2..], None).ok()?;
            i = src.len() - rest.len();
          } else {
            let gt = memchr(b'>', &b[pos + 2..])?;
            i = pos + 2 + gt + 1;
          }
        }
      },
      Some(b'!' | b'?') => {
        let len = scan_markup_decl(&src[pos..])?;
        i = pos + len;
      }
      Some(c) if c.is_ascii_alphabetic() => {
        let name_len = html_tag_name_len(&src[pos + 1..]);
        let tag = &src[pos + 1..pos + 1 + name_len];
        let (_, rest, _) = scan_tag_open_with(&src[pos + 1..], None).ok()?;
        let after_open = src.len() - rest.len();
        if is_rawtext_or_rcdata_tag(tag) {
          if tag.eq_ignore_ascii_case("plaintext") {
            return None;
          }
          let (_, close_end) = find_raw_tag_close(&src[after_open..], tag)?;
          i = after_open + close_end;
        } else {
          i = after_open;
        }
      }
      _ => i = pos + 1,
    }
  }
  None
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
