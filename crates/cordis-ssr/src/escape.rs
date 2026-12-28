use crate::sanitize::has_ascii_prefix;
use memchr::{memchr, memchr2, memchr3};
use std::{borrow::Cow, prelude::v1::*};
#[inline]
pub fn find_byte(needle: u8, hay: &[u8]) -> Option<usize> {
  memchr(needle, hay)
}
#[inline]
pub fn find_byte2(a: u8, b: u8, hay: &[u8]) -> Option<usize> {
  memchr2(a, b, hay)
}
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
pub use cordis_integrity::ascii::has_zero_byte;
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
  t[b'<' as usize] = 1;
  t[b'>' as usize] = 1;
  t
};
const ATTR_ESC_LUT: [u8; 256] = {
  let mut t = TEXT_ESC_LUT;
  t[b'"' as usize] = 1;
  t[b'\'' as usize] = 1;
  t
};
#[inline(always)]
const fn is_esc_byte<const ATTR: bool>(c: u8) -> bool {
  (if ATTR { ATTR_ESC_LUT } else { TEXT_ESC_LUT })[c as usize] != 0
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
  rem.iter().position(|&c| is_esc_byte::<ATTR>(c)).map(|j| off + j)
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
#[cold]
#[inline(never)]
fn write_escaped_html_tail<const ATTR: bool>(s: &str, mut last: usize, base: usize, o: &mut String) {
  let b = s.as_bytes();
  for (j, &c) in b[base..].iter().enumerate() {
    if is_esc_byte::<ATTR>(c) {
      push_clean_seg(s, b, last, base + j, o);
      push_esc_html_byte::<ATTR>(c, o);
      last = base + j + 1;
    }
  }
  if last < b.len() {
    o.push_str(&s[last..]);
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
  let (mut last, mut base) = (p + 1, p + 1);
  let (chunks, rem) = b[last..].as_chunks::<8>();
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
  if !rem.is_empty() {
    write_escaped_html_tail::<ATTR>(s, last, base, o);
  } else if last < b.len() {
    o.push_str(&s[last..]);
  }
}
fn html_char_ref_len(b: &[u8]) -> Option<usize> {
  let rest = b.strip_prefix(b"&")?;
  if let Some(after) = rest.strip_prefix(b"#") {
    let hex = matches!(after.first(), Some(b'x' | b'X'));
    let digits = &after[usize::from(hex)..];
    let n = digits.iter().take(8).take_while(|c| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }).count();
    return (n > 0 && digits.get(n) == Some(&b';')).then_some(3 + usize::from(hex) + n);
  }
  rest.first().filter(|c| c.is_ascii_alphabetic())?;
  let n = 1 + rest[1..].iter().take(31).take_while(|c| c.is_ascii_alphanumeric()).count();
  (rest.get(n) == Some(&b';')).then_some(n + 2)
}
/// Writes an already-HTML-encoded attribute value into a double-quoted attribute,
/// escaping `<`, `>`, `"`, `'` and bare `&` while preserving valid HTML character references.
#[inline]
pub(crate) fn write_escaped_attr_preserving_entities(s: &str, o: &mut String) {
  let b = s.as_bytes();
  let Some(mut i) = find_attr_escape(b) else { return o.push_str(s) };
  o.reserve(b.len().saturating_add(16));
  let mut last = 0usize;
  loop {
    let c = b[i];
    if c == b'&'
      && let Some(len) = html_char_ref_len(&b[i..])
    {
      i += len;
    } else {
      o.push_str(&s[last..i]);
      push_esc_html_byte::<true>(c, o);
      last = i + 1;
      i += 1;
    }
    let Some(rel) = find_attr_escape(&b[i..]) else { break };
    i += rel;
  }
  o.push_str(&s[last..]);
}
#[inline(always)]
fn simd_acc_16<const ATTR: bool>(chunk: &[u8; 16], acc: &mut [u8; 16]) {
  for i in 0..16 {
    let c = chunk[i];
    acc[i] |= if ATTR { u8::from(((c & 0xFE) == 0x26) | ((c & 0xFD) == 0x3C) | (c == b'"')) } else { u8::from(((c & 0xFD) == 0x3C) | (c == b'&')) };
  }
}
#[inline]
fn find_html_escape_simd<const ATTR: bool>(b: &[u8]) -> Option<usize> {
  let (chunks, rem) = b.as_chunks::<16>();
  let mut acc = [0u8; 16];
  for chunk in chunks {
    simd_acc_16::<ATTR>(chunk, &mut acc);
  }
  if !rem.is_empty()
    && let Ok(tail) = <&[u8; 16]>::try_from(&b[b.len() - 16..])
  {
    simd_acc_16::<ATTR>(tail, &mut acc);
  }
  (acc != [0u8; 16]).then(|| find_html_swar::<ATTR>(b)).flatten()
}
#[inline(always)]
fn find_html_escape<const ATTR: bool>(b: &[u8]) -> Option<usize> {
  if !ATTR && b.len() >= 128 {
    memchr3(b'&', b'<', b'>', b)
  } else if b.len() < 16 {
    find_html_swar::<ATTR>(b)
  } else if b.len() < 128 {
    find_html_escape_simd::<ATTR>(b)
  } else {
    find_attr_escape_long(b)
  }
}
/// SIMD/SWAR hybrid search for the first HTML text byte requiring escaping (`&`, `<`, `>`).
#[inline]
pub fn find_text_escape(b: &[u8]) -> Option<usize> {
  find_html_escape::<false>(b)
}
/// SIMD/SWAR hybrid search for the first HTML attribute byte requiring escaping (`&`, `<`, `>`, `"`, `'`).
#[inline]
pub fn find_attr_escape(b: &[u8]) -> Option<usize> {
  find_html_escape::<true>(b)
}
#[inline]
pub fn write_escaped_text(s: &str, o: &mut String) {
  if let Some(p) = find_html_escape::<false>(s.as_bytes()) { write_escaped_html_from::<false>(s, p, o) } else { o.push_str(s) }
}
#[inline]
pub fn escape_text(s: &str) -> Cow<'_, str> {
  escape_html::<false>(s)
}
#[inline]
pub fn write_escaped_attr(s: &str, o: &mut String) {
  if let Some(p) = find_html_escape::<true>(s.as_bytes()) { write_escaped_html_from::<true>(s, p, o) } else { o.push_str(s) }
}
/// Escapes an HTML attribute value (`&`, `<`, `>`, `"`, `'`), borrowing `s` when clean.
#[inline]
pub fn escape_attr(s: &str) -> Cow<'_, str> {
  escape_html::<true>(s)
}
#[inline(never)]
fn find_attr_escape_long(b: &[u8]) -> Option<usize> {
  match memchr3(b'&', b'<', b'>', b) {
    None => memchr2(b'"', b'\'', b),
    Some(p1) => Some(if p1 >= 16 { memchr2(b'"', b'\'', &b[..p1]) } else { b[..p1].iter().position(|&c| c == b'"' || c == b'\'') }.unwrap_or(p1)),
  }
}
#[inline(always)]
fn escape_html<const ATTR: bool>(s: &str) -> Cow<'_, str> {
  match find_html_escape::<ATTR>(s.as_bytes()) {
    None => Cow::Borrowed(s),
    Some(p) => {
      let mut o = String::with_capacity(s.len().saturating_add(s.len().max(32)));
      write_escaped_html_from::<ATTR>(s, p, &mut o);
      Cow::Owned(o)
    }
  }
}
#[inline(always)]
fn is_ls_or_ps(b: &[u8], pos: usize) -> bool {
  b.get(pos + 1) == Some(&0x80) && matches!(b.get(pos + 2), Some(0xA8 | 0xA9))
}
#[cold]
#[inline(never)]
fn find_ls_or_ps_from(b: &[u8], mut pos: usize, lim: usize) -> Option<usize> {
  while !is_ls_or_ps(b, pos) {
    pos += 1 + memchr(0xE2, &b[pos + 1..lim])?;
  }
  Some(pos)
}
#[inline(always)]
fn push_script_json_esc(s: &str, b: &[u8], pos: usize, last: &mut usize, o: &mut String) {
  let (rep, step) = match b[pos] {
    b'&' => ("\\u0026", 1),
    b'<' => ("\\u003c", 1),
    b'>' => ("\\u003e", 1),
    0xE2 if is_ls_or_ps(b, pos) => (if b[pos + 2] == 0xA8 { "\\u2028" } else { "\\u2029" }, 3),
    _ => return,
  };
  push_clean_seg(s, b, *last, pos, o);
  o.push_str(rep);
  *last = pos + step;
}
#[inline(never)]
fn escape_script_json_from(s: &str, p: usize) -> Cow<'_, str> {
  let b = s.as_bytes();
  let mut o = String::with_capacity(b.len().saturating_add(b.len().max(32)));
  let mut last = 0usize;
  push_script_json_esc(s, b, p, &mut last, &mut o);
  let (chunks, rem) = b[last..].as_chunks::<8>();
  let mut base = last;
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let mut m = swar_text_mask(w) | has_zero_byte(w ^ 0xE2E2_E2E2_E2E2_E2E2);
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
  o.push_str(&s[last..]);
  Cow::Owned(o)
}
pub fn escape_script_json(s: &str) -> Cow<'_, str> {
  let b = s.as_bytes();
  let first = match memchr3(b'&', b'<', b'>', b) {
    None => memchr(0xE2, b).and_then(|rel| find_ls_or_ps_from(b, rel, b.len())),
    Some(p1) => Some(memchr(0xE2, &b[..p1]).and_then(|rel| find_ls_or_ps_from(b, rel, p1)).unwrap_or(p1)),
  };
  first.map_or(Cow::Borrowed(s), |p| escape_script_json_from(s, p))
}
fn write_rep(s: &str, mut p: usize, o: &mut String, find: fn(&str, usize) -> Option<usize>, rep: &str, step: usize) {
  o.reserve(s.len().saturating_add(8));
  let mut last = 0;
  loop {
    o.extend([&s[last..p], rep]);
    last = p + step;
    let Some(n) = find(s, last) else { break };
    p = n;
  }
  o.push_str(&s[last..]);
}
fn escape_rep<'a>(s: &'a str, first: Option<usize>, find: fn(&str, usize) -> Option<usize>, rep: &str, step: usize) -> Cow<'a, str> {
  first.map_or(Cow::Borrowed(s), |f| {
    let mut o = String::with_capacity(s.len() + 8);
    write_rep(s, f, &mut o, find, rep, step);
    Cow::Owned(o)
  })
}
fn find_lt_matching(s: &str, mut i: usize, pred: impl Fn(&str, usize) -> bool) -> Option<usize> {
  while let Some(r) = memchr(b'<', &s.as_bytes()[i..]) {
    if pred(s, i + r) {
      return Some(i + r);
    }
    i += r + 1;
  }
  None
}
fn find_style_close(s: &str, i: usize) -> Option<usize> {
  find_lt_matching(s, i, |s, pos| s.as_bytes().get(pos + 1) == Some(&b'/'))
}
fn find_script_close(s: &str, i: usize) -> Option<usize> {
  find_lt_matching(s, i, |s, pos| {
    let rest = &s.as_bytes()[pos + 1..];
    match rest.first() {
      Some(&b'/') => has_ascii_prefix(&s[pos + 2..], b"script"),
      Some(&b'!') => rest.starts_with(b"!--"),
      _ => false,
    }
  })
}
fn find_template_close(s: &str, i: usize) -> Option<usize> {
  find_lt_matching(s, i, |s, pos| {
    s[pos..].strip_prefix("</").is_some_and(|a| has_ascii_prefix(a, b"template") && a.as_bytes().get(8).is_none_or(|&c| c.is_ascii_whitespace() || matches!(c, b'/' | b'>')))
  })
}
macro_rules! escape_pair {
  ($write:ident, $esc:ident, $find:ident, $rep:expr, $step:expr) => {
    #[inline]
    pub fn $write(s: &str, o: &mut String) {
      if let Some(f) = $find(s, 0) {
        write_rep(s, f, o, $find, $rep, $step);
      } else {
        o.push_str(s);
      }
    }
    #[inline]
    pub fn $esc(s: &str) -> Cow<'_, str> {
      escape_rep(s, $find(s, 0), $find, $rep, $step)
    }
  };
}
escape_pair!(write_escaped_script_content, escape_script_content, find_script_close, "<\\", 1);
escape_pair!(write_escaped_template, escape_template, find_template_close, "&lt;", 1);
#[cold]
#[inline(never)]
fn escape_style_from(s: &str, first: usize) -> Cow<'_, str> {
  escape_rep(s, if s.as_bytes().get(first + 1) == Some(&b'/') { Some(first) } else { find_style_close(s, first + 1) }, find_style_close, "<\\/", 2)
}
#[inline]
pub fn write_escaped_style(s: &str, o: &mut String) {
  if let Some(f) = find_style_close(s, 0) { write_rep(s, f, o, find_style_close, "<\\/", 2) } else { o.push_str(s) }
}
#[inline]
pub fn escape_style(s: &str) -> Cow<'_, str> {
  memchr(b'<', s.as_bytes()).map_or(Cow::Borrowed(s), |first| escape_style_from(s, first))
}
