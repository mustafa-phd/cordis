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

/// Writes a single HTML attribute ` name="escaped_val"` to `o`.
#[inline]
pub fn write_attr(o: &mut String, name: &str, val: &str) {
  o.reserve(name.len() + val.len() + 4);
  o.push(' ');
  o.push_str(name);
  o.push_str("=\"");
  write_escaped_attr(val, o);
  o.push('"');
}

const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR helper: sets the high bit (`0x80`) of each zero byte lane in `x`.
#[inline(always)]
pub const fn has_zero_byte(x: u64) -> u64 {
  !(((x & MASK_7F) + MASK_7F) | x | MASK_7F)
}

/// SWAR helper: returns a non-zero lane mask for any `&`, `<`, or `>` byte in `w`.
#[inline(always)]
pub const fn swar_text_mask(w: u64) -> u64 {
  has_zero_byte(w ^ 0x2626_2626_2626_2626) | has_zero_byte((w & 0xFDFD_FDFD_FDFD_FDFD) ^ 0x3C3C_3C3C_3C3C_3C3C)
}

/// SWAR helper: returns a non-zero lane mask for any `&`, `<`, `>`, `"`, or `'` byte in `w`.
#[inline(always)]
pub const fn swar_attr_mask(w: u64) -> u64 {
  has_zero_byte((w & 0xFEFE_FEFE_FEFE_FEFE) ^ 0x2626_2626_2626_2626) | has_zero_byte((w & 0xFDFD_FDFD_FDFD_FDFD) ^ 0x3C3C_3C3C_3C3C_3C3C) | has_zero_byte(w ^ 0x2222_2222_2222_2222)
}

#[inline(always)]
const fn swar_script_json_mask(w: u64) -> u64 {
  swar_text_mask(w) | has_zero_byte(w ^ 0xE2E2_E2E2_E2E2_E2E2)
}

/// SWAR helper: returns the byte lane offset (`0..8`) of the lowest set lane in a non-zero `mask`.
#[inline(always)]
pub const fn first_mask_offset(mask: u64) -> usize {
  (mask.trailing_zeros() >> 3) as usize
}

#[inline(always)]
const fn swar_html_mask<const ATTR: bool>(w: u64) -> u64 {
  if ATTR { swar_attr_mask(w) } else { swar_text_mask(w) }
}

const TEXT_ESC_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  t[b'&' as usize] = 1;
  t[b'<' as usize] = 2;
  t[b'>' as usize] = 3;
  t
};

const ATTR_ESC_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  t[b'&' as usize] = 1;
  t[b'<' as usize] = 2;
  t[b'>' as usize] = 3;
  t[b'"' as usize] = 4;
  t[b'\'' as usize] = 5;
  t
};

#[inline(always)]
fn find_html_swar<const ATTR: bool>(b: &[u8]) -> Option<usize> {
  let (chunks, rem) = b.as_chunks::<8>();
  let mut off = 0usize;
  for chunk in chunks {
    let m = swar_html_mask::<ATTR>(u64::from_le_bytes(*chunk));
    if m != 0 {
      return Some(off + first_mask_offset(m));
    }
    off += 8;
  }
  let lut = if ATTR { &ATTR_ESC_LUT } else { &TEXT_ESC_LUT };
  for (j, &c) in rem.iter().enumerate() {
    if lut[c as usize] != 0 {
      return Some(off + j);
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
fn push_clean_seg(s: &str, b: &[u8], last: usize, pos: usize, o: &mut String) {
  let len = pos - last;
  if len == 1 && b[last] < 0x80 {
    o.push(b[last] as char);
  } else if len > 0 {
    o.push_str(&s[last..pos]);
  }
}

#[inline(never)]
fn write_escaped_html_from<const ATTR: bool>(s: &str, p: usize, o: &mut String) {
  let b = s.as_bytes();
  let need = b.len().saturating_add(b.len().max(32));
  if o.capacity() - o.len() < need {
    o.reserve(need);
  }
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
      m &= m - 1;
      push_clean_seg(s, b, last, pos, o);
      push_esc_html_byte::<ATTR>(b[pos], o);
      last = pos + 1;
    }
    base += 8;
  }
  let lut = if ATTR { &ATTR_ESC_LUT } else { &TEXT_ESC_LUT };
  for (j, &c) in rem.iter().enumerate() {
    if lut[c as usize] != 0 {
      let pos = base + j;
      push_clean_seg(s, b, last, pos, o);
      push_esc_html_byte::<ATTR>(c, o);
      last = pos + 1;
    }
  }
  if last < b.len() {
    o.push_str(&s[last..]);
  }
}

#[inline]
fn html_char_ref_len(b: &[u8]) -> Option<usize> {
  let rest = b.strip_prefix(b"&")?;
  if let Some(after) = rest.strip_prefix(b"#") {
    let (digits, is_hex) = match after.first() {
      Some(b'x' | b'X') => (&after[1..], true),
      _ => (after, false),
    };
    let n = digits.iter().take(8).take_while(|c| if is_hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }).count();
    return (n > 0 && digits.get(n) == Some(&b';')).then_some(2 + usize::from(is_hex) + n + 1);
  }
  if !rest.first().is_some_and(u8::is_ascii_alphabetic) {
    return None;
  }
  let n = 1 + rest[1..].iter().take(31).take_while(|c| c.is_ascii_alphanumeric()).count();
  (rest.get(n) == Some(&b';')).then_some(n + 2)
}

/// Writes an already-HTML-encoded attribute value into a double-quoted attribute,
/// escaping `<`, `>`, `"`, `'` and bare `&` while preserving valid HTML character references.
#[inline]
pub(crate) fn write_escaped_attr_preserving_entities(s: &str, o: &mut String) {
  let b = s.as_bytes();
  let Some(mut i) = find_attr_escape(b) else {
    o.push_str(s);
    return;
  };
  o.reserve(b.len().saturating_add(16));
  let mut last = 0usize;
  loop {
    let c = b[i];
    if c == b'&'
      && let Some(len) = html_char_ref_len(&b[i..])
    {
      i += len;
    } else if ATTR_ESC_LUT[c as usize] != 0 {
      if last < i {
        o.push_str(&s[last..i]);
      }
      push_esc_html_byte::<true>(c, o);
      i += 1;
      last = i;
    } else {
      i += 1;
    }
    let Some(rel) = find_attr_escape(&b[i..]) else { break };
    i += rel;
  }
  if last < b.len() {
    o.push_str(&s[last..]);
  }
}

#[inline(always)]
fn has_html_escape_simd<const ATTR: bool>(b: &[u8]) -> bool {
  let (chunks, rem) = b.as_chunks::<16>();
  let mut acc = [0u8; 16];
  for chunk in chunks {
    for i in 0..16 {
      let c = chunk[i];
      acc[i] |= if ATTR { u8::from(((c & 0xFE) == 0x26) | ((c & 0xFD) == 0x3C) | (c == b'"')) } else { u8::from(((c & 0xFD) == 0x3C) | (c == b'&')) };
    }
  }
  if !rem.is_empty() {
    let tail = &b[b.len() - 16..];
    for i in 0..16 {
      let c = tail[i];
      acc[i] |= if ATTR { u8::from(((c & 0xFE) == 0x26) | ((c & 0xFD) == 0x3C) | (c == b'"')) } else { u8::from(((c & 0xFD) == 0x3C) | (c == b'&')) };
    }
  }
  acc != [0u8; 16]
}

#[inline]
fn find_html_escape_simd<const ATTR: bool>(b: &[u8]) -> Option<usize> {
  if !has_html_escape_simd::<ATTR>(b) {
    return None;
  }
  find_html_swar::<ATTR>(b)
}

/// SIMD/SWAR hybrid search for the first HTML text byte requiring escaping (`&`, `<`, `>`).
#[inline]
pub fn find_text_escape(b: &[u8]) -> Option<usize> {
  if b.len() >= 128 {
    memchr3(b'&', b'<', b'>', b)
  } else if b.len() >= 16 {
    find_html_escape_simd::<false>(b)
  } else {
    find_html_swar::<false>(b)
  }
}

#[inline(never)]
fn find_attr_escape_long(b: &[u8]) -> Option<usize> {
  match memchr3(b'&', b'<', b'>', b) {
    None => memchr2(b'"', b'\'', b),
    Some(p1) => {
      let p2 = if p1 >= 16 { memchr2(b'"', b'\'', &b[..p1]) } else { b[..p1].iter().position(|&c| c == b'"' || c == b'\'') };
      Some(p2.unwrap_or(p1))
    }
  }
}

/// SIMD/SWAR hybrid search for the first HTML attribute byte requiring escaping (`&`, `<`, `>`, `"`, `'`).
#[inline]
pub fn find_attr_escape(b: &[u8]) -> Option<usize> {
  if b.len() < 16 {
    find_html_swar::<true>(b)
  } else if b.len() < 128 {
    find_html_escape_simd::<true>(b)
  } else {
    find_attr_escape_long(b)
  }
}

#[inline(always)]
fn escape_html<const ATTR: bool>(s: &str) -> Cow<'_, str> {
  let first = if ATTR { find_attr_escape(s.as_bytes()) } else { find_text_escape(s.as_bytes()) };
  match first {
    None => Cow::Borrowed(s),
    Some(p) => {
      let mut o = String::with_capacity(s.len().saturating_add(s.len().max(32)));
      write_escaped_html_from::<ATTR>(s, p, &mut o);
      Cow::Owned(o)
    }
  }
}

#[inline]
pub fn write_escaped_text(s: &str, o: &mut String) {
  if let Some(p) = find_text_escape(s.as_bytes()) {
    write_escaped_html_from::<false>(s, p, o);
  } else {
    o.push_str(s);
  }
}

#[inline]
pub fn escape_text(s: &str) -> Cow<'_, str> {
  escape_html::<false>(s)
}

#[inline]
pub fn write_escaped_attr(s: &str, o: &mut String) {
  if let Some(p) = find_attr_escape(s.as_bytes()) {
    write_escaped_html_from::<true>(s, p, o);
  } else {
    o.push_str(s);
  }
}

/// Escapes an HTML attribute value (`&`, `<`, `>`, `"`, `'`), borrowing `s` when clean.
#[inline]
pub fn escape_attr(s: &str) -> Cow<'_, str> {
  escape_html::<true>(s)
}

#[inline(always)]
fn is_ls_or_ps(b: &[u8], pos: usize) -> bool {
  b.get(pos + 1) == Some(&0x80) && matches!(b.get(pos + 2), Some(0xA8 | 0xA9))
}

#[cold]
#[inline(never)]
fn find_ls_or_ps_from(b: &[u8], mut pos: usize, lim: usize) -> Option<usize> {
  loop {
    if is_ls_or_ps(b, pos) {
      return Some(pos);
    }
    pos += 1 + memchr(0xE2, &b[pos + 1..lim])?;
  }
}

#[inline]
fn find_script_json_first(b: &[u8]) -> Option<usize> {
  if b.len() >= 64 {
    return match memchr3(b'&', b'<', b'>', b) {
      None => memchr(0xE2, b).and_then(|rel| find_ls_or_ps_from(b, rel, b.len())),
      Some(p1) => {
        let e2 = if p1 >= 16 { memchr(0xE2, &b[..p1]) } else { b[..p1].iter().position(|&c| c == 0xE2) };
        Some(e2.and_then(|rel| find_ls_or_ps_from(b, rel, p1)).unwrap_or(p1))
      }
    };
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
  rem.iter().enumerate().find_map(|(j, &c)| (matches!(c, b'&' | b'<' | b'>') || (c == 0xE2 && is_ls_or_ps(b, base + j))).then_some(base + j))
}

// Script JSON escapes for '&' (6), '<' (12), '>' (14) indexed by `c & 15`.
const SCRIPT_JSON_ENTITIES: [&str; 16] = {
  let mut t = ["\\u003e"; 16];
  t[(b'&' & 15) as usize] = "\\u0026";
  t[(b'<' & 15) as usize] = "\\u003c";
  t[(b'>' & 15) as usize] = "\\u003e";
  t
};

#[inline(always)]
fn push_script_json_esc(s: &str, b: &[u8], pos: usize, last: &mut usize, o: &mut String) {
  let c = b[pos];
  let (rep, step) = if c != 0xE2 {
    (&SCRIPT_JSON_ENTITIES[(c & 15) as usize][..6], 1)
  } else if is_ls_or_ps(b, pos) {
    (if b[pos + 2] == 0xA8 { "\\u2028" } else { "\\u2029" }, 3)
  } else {
    return;
  };
  push_clean_seg(s, b, *last, pos, o);
  o.push_str(&rep[..6]);
  *last = pos + step;
}

#[inline(never)]
fn escape_script_json_from(s: &str, p: usize) -> Cow<'_, str> {
  let b = s.as_bytes();
  let mut o = String::with_capacity(b.len().saturating_add(b.len().max(32)));
  if p > 0 {
    o.push_str(&s[..p]);
  }
  let mut last = if b[p] == 0xE2 {
    o.push_str(if b[p + 2] == 0xA8 { "\\u2028" } else { "\\u2029" });
    p + 3
  } else {
    o.push_str(&SCRIPT_JSON_ENTITIES[(b[p] & 15) as usize][..6]);
    p + 1
  };
  let (chunks, rem) = b[last..].as_chunks::<8>();
  let mut base = last;
  for chunk in chunks {
    let mut m = swar_script_json_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      m &= m - 1;
      push_script_json_esc(s, b, pos, &mut last, &mut o);
    }
    base += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    if matches!(c, b'&' | b'<' | b'>' | 0xE2) {
      push_script_json_esc(s, b, base + j, &mut last, &mut o);
    }
  }
  if last < b.len() {
    o.push_str(&s[last..]);
  }
  Cow::Owned(o)
}

pub fn escape_script_json(s: &str) -> Cow<'_, str> {
  match find_script_json_first(s.as_bytes()) {
    None => Cow::Borrowed(s),
    Some(p) => escape_script_json_from(s, p),
  }
}

#[inline]
fn write_rep(s: &str, mut p: usize, o: &mut String, find: fn(&str, usize) -> Option<usize>, rep: &str, step: usize) {
  o.reserve(s.len().saturating_add(8));
  let mut last = 0;
  loop {
    o.push_str(&s[last..p]);
    o.push_str(rep);
    last = p + step;
    let Some(n) = find(s, last) else { break };
    p = n;
  }
  o.push_str(&s[last..]);
}

#[inline]
fn escape_rep<'a>(s: &'a str, first: Option<usize>, find: fn(&str, usize) -> Option<usize>, rep: &str, step: usize) -> Cow<'a, str> {
  match first {
    None => Cow::Borrowed(s),
    Some(f) => {
      let mut o = String::with_capacity(s.len() + 8);
      write_rep(s, f, &mut o, find, rep, step);
      Cow::Owned(o)
    }
  }
}

#[inline]
fn find_style_close(s: &str, mut i: usize) -> Option<usize> {
  let b = s.as_bytes();
  while let Some(r) = memchr(b'<', &b[i..]) {
    let pos = i + r;
    if b.get(pos + 1) == Some(&b'/') {
      return Some(pos);
    }
    i = pos + 1;
  }
  None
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

#[inline]
fn find_style_close_from(s: &str, first: usize) -> Option<usize> {
  if s.as_bytes().get(first + 1) == Some(&b'/') { Some(first) } else { find_style_close(s, first + 1) }
}

#[inline]
pub fn write_escaped_style(s: &str, o: &mut String) {
  if let Some(f) = memchr(b'<', s.as_bytes()).and_then(|first| find_style_close_from(s, first)) {
    write_rep(s, f, o, find_style_close, "<\\/", 2);
  } else {
    o.push_str(s);
  }
}

#[cold]
#[inline(never)]
fn escape_style_from(s: &str, first: usize) -> Cow<'_, str> {
  escape_rep(s, find_style_close_from(s, first), find_style_close, "<\\/", 2)
}

#[inline]
pub fn escape_style(s: &str) -> Cow<'_, str> {
  match memchr(b'<', s.as_bytes()) {
    None => Cow::Borrowed(s),
    Some(first) => escape_style_from(s, first),
  }
}

#[inline]
pub fn write_escaped_template(s: &str, o: &mut String) {
  if let Some(f) = find_template_close(s, 0) {
    write_rep(s, f, o, find_template_close, "&lt;", 1);
  } else {
    o.push_str(s);
  }
}

#[inline]
pub fn escape_template(s: &str) -> Cow<'_, str> {
  escape_rep(s, find_template_close(s, 0), find_template_close, "&lt;", 1)
}
