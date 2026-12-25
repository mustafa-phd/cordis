use crate::sanitize::is_tag_match;
use memchr::{memchr, memchr2, memchr3};
use std::{borrow::Cow, prelude::v1::*};

/// SIMD-accelerated single-byte search (delegates to `memchr`).
#[inline]
pub fn find_byte(needle: u8, hay: &[u8]) -> Option<usize> {
  memchr(needle, hay)
}

/// SIMD-accelerated 2-byte search (delegates to `memchr2`).
#[inline]
pub fn find_byte2(a: u8, b: u8, hay: &[u8]) -> Option<usize> {
  memchr2(a, b, hay)
}

/// SIMD-accelerated 3-byte search (delegates to `memchr3`).
#[inline]
pub fn find_byte3(a: u8, b: u8, c: u8, hay: &[u8]) -> Option<usize> {
  memchr3(a, b, c, hay)
}

#[inline]
pub(crate) fn write_attr(o: &mut String, name: &str, val: &str) {
  o.reserve(name.len() + val.len() + 4);
  o.push(' ');
  o.push_str(name);
  o.push_str("=\"");
  write_escaped_attr(val, o);
  o.push('"');
}

const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;

#[inline(always)]
pub(crate) const fn splat(b: u8) -> u64 {
  u64::from_ne_bytes([b; 8])
}

#[inline(always)]
pub(crate) const fn has_zero_byte(x: u64) -> u64 {
  !(((x & MASK_7F) + MASK_7F) | x | MASK_7F)
}

#[inline(always)]
const fn swar_text_mask(w: u64) -> u64 {
  // '&' (0x26), '<' (0x3C) and '>' (0x3E) via (b & !2) == 0x3C
  let amp = w ^ 0x2626_2626_2626_2626;
  let lt_gt = (w & 0xFDFD_FDFD_FDFD_FDFD) ^ 0x3C3C_3C3C_3C3C_3C3C;
  has_zero_byte(amp) | has_zero_byte(lt_gt)
}

#[inline(always)]
const fn swar_attr_mask(w: u64) -> u64 {
  // '&' (0x26) and '\'' (0x27) via (b & !1) == 0x26
  // '<' (0x3C) and '>' (0x3E) via (b & !2) == 0x3C
  // '"' (0x22)
  let amp_apos = (w & 0xFEFE_FEFE_FEFE_FEFE) ^ 0x2626_2626_2626_2626;
  let lt_gt = (w & 0xFDFD_FDFD_FDFD_FDFD) ^ 0x3C3C_3C3C_3C3C_3C3C;
  let quot = w ^ 0x2222_2222_2222_2222;
  has_zero_byte(amp_apos) | has_zero_byte(lt_gt) | has_zero_byte(quot)
}

#[inline(always)]
const fn swar_script_json_mask(w: u64) -> u64 {
  let e2 = w ^ 0xE2E2_E2E2_E2E2_E2E2;
  swar_text_mask(w) | has_zero_byte(e2)
}

#[inline(always)]
pub(crate) const fn first_mask_offset(mask: u64) -> usize {
  (mask.trailing_zeros() >> 3) as usize
}

#[inline(always)]
const fn swar_html_mask<const ATTR: bool>(w: u64) -> u64 {
  if ATTR { swar_attr_mask(w) } else { swar_text_mask(w) }
}

#[inline(always)]
const fn is_html_esc_byte<const ATTR: bool>(c: u8) -> bool {
  if ATTR { matches!(c, b'&' | b'<' | b'>' | b'"' | b'\'') } else { matches!(c, b'&' | b'<' | b'>') }
}

#[inline]
fn find_html_swar<const ATTR: bool>(b: &[u8], start: usize) -> Option<usize> {
  let slice = &b[start..];
  let (chunks, rem) = slice.as_chunks::<8>();
  let mut off = 0usize;
  for chunk in chunks {
    let m = swar_html_mask::<ATTR>(u64::from_le_bytes(*chunk));
    if m != 0 {
      return Some(start + off + first_mask_offset(m));
    }
    off += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    if is_html_esc_byte::<ATTR>(c) {
      return Some(start + off + j);
    }
  }
  None
}

#[inline(always)]
fn push_esc_html_byte<const ATTR: bool>(c: u8, o: &mut String) {
  if ATTR {
    match c {
      b'&' => o.push_str("&amp;"),
      b'<' => o.push_str("&lt;"),
      b'>' => o.push_str("&gt;"),
      b'"' => o.push_str("&quot;"),
      _ => o.push_str("&#39;"),
    }
  } else {
    match c {
      b'&' => o.push_str("&amp;"),
      b'<' => o.push_str("&lt;"),
      _ => o.push_str("&gt;"),
    }
  }
}

#[inline(always)]
fn write_escaped_html_from<const ATTR: bool>(s: &str, p: usize, o: &mut String) {
  let b = s.as_bytes();
  o.reserve(b.len().saturating_add(16));
  if p > 0 {
    o.push_str(&s[..p]);
  }
  push_esc_html_byte::<ATTR>(b[p], o);
  let mut last = p + 1;
  let (chunks, rem) = b[last..].as_chunks::<8>();
  let mut base = last;
  for chunk in chunks {
    let mut m = swar_html_mask::<ATTR>(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      if last < pos {
        o.push_str(&s[last..pos]);
      }
      push_esc_html_byte::<ATTR>(b[pos], o);
      last = pos + 1;
      m &= m - 1;
    }
    base += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    if is_html_esc_byte::<ATTR>(c) {
      let pos = base + j;
      if last < pos {
        o.push_str(&s[last..pos]);
      }
      push_esc_html_byte::<ATTR>(c, o);
      last = pos + 1;
    }
  }
  if last < b.len() {
    o.push_str(&s[last..]);
  }
}

#[inline(always)]
fn write_escaped_html_single_pass<const ATTR: bool>(s: &str, o: &mut String) {
  let b = s.as_bytes();
  let (chunks, rem) = b.as_chunks::<8>();
  let mut base = 0usize;
  let mut last = 0usize;
  let mut reserved = false;
  for chunk in chunks {
    let mut m = swar_html_mask::<ATTR>(u64::from_le_bytes(*chunk));
    if m != 0 {
      if !reserved {
        o.reserve(b.len().saturating_add(16));
        reserved = true;
      }
      while m != 0 {
        let pos = base + first_mask_offset(m);
        if last < pos {
          o.push_str(&s[last..pos]);
        }
        push_esc_html_byte::<ATTR>(b[pos], o);
        last = pos + 1;
        m &= m - 1;
      }
    }
    base += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    if is_html_esc_byte::<ATTR>(c) {
      if !reserved {
        o.reserve(b.len().saturating_add(16));
        reserved = true;
      }
      let pos = base + j;
      if last < pos {
        o.push_str(&s[last..pos]);
      }
      push_esc_html_byte::<ATTR>(c, o);
      last = pos + 1;
    }
  }
  if !reserved {
    o.push_str(s);
  } else if last < b.len() {
    o.push_str(&s[last..]);
  }
}

#[inline]
pub fn write_escaped_text(s: &str, o: &mut String) {
  let b = s.as_bytes();
  if b.len() >= 32 {
    if let Some(p) = memchr3(b'&', b'<', b'>', b) {
      write_escaped_html_from::<false>(s, p, o);
    } else {
      o.push_str(s);
    }
  } else {
    write_escaped_html_single_pass::<false>(s, o);
  }
}

pub fn escape_text(s: &str) -> Cow<'_, str> {
  let b = s.as_bytes();
  let first = if b.len() >= 32 { memchr3(b'&', b'<', b'>', b) } else { find_html_swar::<false>(b, 0) };
  match first {
    None => Cow::Borrowed(s),
    Some(p) => {
      let mut o = String::with_capacity(b.len().saturating_add(16));
      write_escaped_html_from::<false>(s, p, &mut o);
      Cow::Owned(o)
    }
  }
}

#[inline]
pub fn write_escaped_attr(s: &str, o: &mut String) {
  let b = s.as_bytes();
  if b.len() >= 32 {
    let p1 = memchr3(b'&', b'<', b'>', b);
    let lim = p1.unwrap_or(b.len());
    let p2 = if lim >= 16 { memchr2(b'"', b'\'', &b[..lim]) } else { b[..lim].iter().position(|&c| c == b'"' || c == b'\'') };
    if let Some(p) = p2.or(p1) {
      write_escaped_html_from::<true>(s, p, o);
    } else {
      o.push_str(s);
    }
  } else {
    write_escaped_html_single_pass::<true>(s, o);
  }
}

#[inline]
fn is_ls_or_ps(b: &[u8], pos: usize) -> bool {
  b.get(pos + 1) == Some(&0x80) && matches!(b.get(pos + 2), Some(0xA8 | 0xA9))
}

#[inline]
fn find_script_json_first(b: &[u8]) -> Option<usize> {
  if b.len() >= 64 {
    let p1 = memchr3(b'&', b'<', b'>', b);
    let lim = p1.unwrap_or(b.len());
    let mut off = 0;
    while let Some(rel) = memchr(0xE2, &b[off..lim]) {
      let pos = off + rel;
      if is_ls_or_ps(b, pos) {
        return Some(pos);
      }
      off = pos + 1;
    }
    return p1;
  }
  let (chunks, rem) = b.as_chunks::<8>();
  let mut base = 0usize;
  for chunk in chunks {
    let mut m = swar_script_json_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      if b[pos] != 0xE2 || is_ls_or_ps(b, pos) {
        return Some(pos);
      }
      m &= m - 1;
    }
    base += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    if matches!(c, b'&' | b'<' | b'>') || (c == 0xE2 && is_ls_or_ps(b, base + j)) {
      return Some(base + j);
    }
  }
  None
}

#[inline]
fn script_json_rep(b: &[u8], pos: usize) -> Option<(&'static str, usize)> {
  match b[pos] {
    b'<' => Some((r"\u003c", 1)),
    b'>' => Some((r"\u003e", 1)),
    b'&' => Some((r"\u0026", 1)),
    0xE2 if is_ls_or_ps(b, pos) => Some((if b[pos + 2] == 0xA8 { r"\u2028" } else { r"\u2029" }, 3)),
    _ => None,
  }
}

pub fn escape_script_json(s: &str) -> Cow<'_, str> {
  let b = s.as_bytes();
  let Some(p) = find_script_json_first(b) else {
    return Cow::Borrowed(s);
  };
  let mut o = String::with_capacity(b.len().saturating_add(16));
  if p > 0 {
    o.push_str(&s[..p]);
  }
  let Some((rep, len)) = script_json_rep(b, p) else {
    return Cow::Borrowed(s);
  };
  o.push_str(rep);
  let mut last = p + len;
  let (chunks, rem) = b[last..].as_chunks::<8>();
  let mut base = last;
  for chunk in chunks {
    let mut m = swar_script_json_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      m &= m - 1;
      if let Some((rep, len)) = script_json_rep(b, pos) {
        if last < pos {
          o.push_str(&s[last..pos]);
        }
        o.push_str(rep);
        last = pos + len;
      }
    }
    base += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    if matches!(c, b'&' | b'<' | b'>' | 0xE2)
      && let Some((rep, len)) = script_json_rep(b, base + j)
    {
      let pos = base + j;
      if last < pos {
        o.push_str(&s[last..pos]);
      }
      o.push_str(rep);
      last = pos + len;
    }
  }
  if last < b.len() {
    o.push_str(&s[last..]);
  }
  Cow::Owned(o)
}

#[inline]
fn write_rep<F: Fn(&str, usize) -> Option<usize>, E: Fn(&str, usize, &mut String) -> usize>(s: &str, mut p: usize, o: &mut String, find: F, emit: E) {
  o.reserve(s.len().saturating_add(8));
  let mut last = 0;
  loop {
    o.push_str(&s[last..p]);
    last = p + emit(s, p, o);
    let Some(n) = find(s, last) else { break };
    p = n;
  }
  o.push_str(&s[last..]);
}

fn find_template_close(s: &str, mut i: usize) -> Option<usize> {
  let b = s.as_bytes();
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let pos = i + rel;
    if is_tag_match(&s[pos..], "</", b"template", true) {
      return Some(pos);
    }
    i = pos + 1;
  }
  None
}

macro_rules! def_esc {
  ($($cow:ident, $write:ident, $find:expr, $emit:expr);* $(;)?) => {$(
    pub fn $write(s: &str, o: &mut String) { if let Some(f) = ($find)(s, 0) { write_rep(s, f, o, $find, $emit); } else { o.push_str(s); } }
    pub fn $cow(s: &str) -> Cow<'_, str> { ($find)(s, 0).map_or(Cow::Borrowed(s), |f| { let mut o = String::with_capacity(s.len() + 8); write_rep(s, f, &mut o, $find, $emit); Cow::Owned(o) }) }
  )*};
}

def_esc!(
  escape_style, write_escaped_style, |s: &str, mut i: usize| { let b = s.as_bytes(); while let Some(r) = memchr(b'<', &b[i..]) { if b.get(i + r + 1) == Some(&b'/') { return Some(i + r); } i += r + 1; } None }, |_, _, o| { o.push_str("<\\/"); 2 };
  escape_template, write_escaped_template, find_template_close, |_, _, o| { o.push_str("&lt;"); 1 };
);
