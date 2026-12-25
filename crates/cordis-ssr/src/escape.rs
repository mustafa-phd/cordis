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
fn push_esc_html_bytes<const ATTR: bool>(c: u8, v: &mut Vec<u8>) {
  if ATTR {
    match c {
      b'&' => v.extend_from_slice(b"&amp;"),
      b'<' => v.extend_from_slice(b"&lt;"),
      b'>' => v.extend_from_slice(b"&gt;"),
      b'"' => v.extend_from_slice(b"&quot;"),
      _ => v.extend_from_slice(b"&#39;"),
    }
  } else {
    match c {
      b'&' => v.extend_from_slice(b"&amp;"),
      b'<' => v.extend_from_slice(b"&lt;"),
      _ => v.extend_from_slice(b"&gt;"),
    }
  }
}

#[inline(always)]
fn write_escaped_html_from_vec<const ATTR: bool>(b: &[u8], p: usize, v: &mut Vec<u8>) {
  let max_len = b.len().saturating_mul(if ATTR { 6 } else { 5 });
  if b.len() <= 192 && max_len <= v.capacity() {
    v.resize(max_len, 0);
    let dst = v.as_mut_slice();
    if p > 0 {
      dst[..p].copy_from_slice(&b[..p]);
    }
    let mut out = p;
    for &c in &b[p..] {
      match c {
        b'&' => {
          dst[out..out + 5].copy_from_slice(b"&amp;");
          out += 5;
        }
        b'<' => {
          dst[out..out + 4].copy_from_slice(b"&lt;");
          out += 4;
        }
        b'>' => {
          dst[out..out + 4].copy_from_slice(b"&gt;");
          out += 4;
        }
        b'"' if ATTR => {
          dst[out..out + 6].copy_from_slice(b"&quot;");
          out += 6;
        }
        b'\'' if ATTR => {
          dst[out..out + 5].copy_from_slice(b"&#39;");
          out += 5;
        }
        _ => {
          dst[out] = c;
          out += 1;
        }
      }
    }
    v.truncate(out);
    return;
  }
  v.reserve(b.len().saturating_add((b.len() >> 1).max(32)));
  if p > 0 {
    v.extend_from_slice(&b[..p]);
  }
  push_esc_html_bytes::<ATTR>(b[p], v);
  let mut last = p + 1;
  let (chunks, rem) = b[last..].as_chunks::<8>();
  let mut base = last;
  for chunk in chunks {
    let mut m = swar_html_mask::<ATTR>(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      m &= m - 1;
      if last < pos {
        v.extend_from_slice(&b[last..pos]);
      }
      push_esc_html_bytes::<ATTR>(b[pos], v);
      last = pos + 1;
    }
    base += 8;
  }
  let lut = if ATTR { &ATTR_ESC_LUT } else { &TEXT_ESC_LUT };
  for (j, &c) in rem.iter().enumerate() {
    if lut[c as usize] != 0 {
      let pos = base + j;
      if last < pos {
        v.extend_from_slice(&b[last..pos]);
      }
      push_esc_html_bytes::<ATTR>(c, v);
      last = pos + 1;
    }
  }
  if last < b.len() {
    v.extend_from_slice(&b[last..]);
  }
}

#[inline(never)]
fn write_escaped_html_from<const ATTR: bool>(s: &str, p: usize, o: &mut String) {
  let b = s.as_bytes();
  if o.is_empty() {
    let mut v = core::mem::take(o).into_bytes();
    write_escaped_html_from_vec::<ATTR>(b, p, &mut v);
    if let Ok(valid) = String::from_utf8(v) {
      *o = valid;
      return;
    }
  }
  o.reserve(b.len().saturating_add((b.len() >> 1).max(32)));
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
      if last < pos {
        o.push_str(&s[last..pos]);
      }
      push_esc_html_byte::<ATTR>(b[pos], o);
      last = pos + 1;
    }
    base += 8;
  }
  let lut = if ATTR { &ATTR_ESC_LUT } else { &TEXT_ESC_LUT };
  for (j, &c) in rem.iter().enumerate() {
    if lut[c as usize] != 0 {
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

#[inline]
pub fn write_escaped_text(s: &str, o: &mut String) {
  let b = s.as_bytes();
  let first = if b.len() >= 32 { memchr3(b'&', b'<', b'>', b) } else { find_html_swar::<false>(b) };
  if let Some(p) = first {
    write_escaped_html_from::<false>(s, p, o);
  } else {
    o.push_str(s);
  }
}

#[inline]
pub fn escape_text(s: &str) -> Cow<'_, str> {
  let b = s.as_bytes();
  let first = if b.len() >= 32 { memchr3(b'&', b'<', b'>', b) } else { find_html_swar::<false>(b) };
  match first {
    None => Cow::Borrowed(s),
    Some(p) => {
      let mut o = String::with_capacity(b.len().saturating_add((b.len() >> 1).max(32)));
      write_escaped_html_from::<false>(s, p, &mut o);
      Cow::Owned(o)
    }
  }
}

#[inline]
pub fn write_escaped_attr(s: &str, o: &mut String) {
  let b = s.as_bytes();
  let first = if b.len() >= 32 {
    let p1 = memchr3(b'&', b'<', b'>', b);
    let lim = p1.unwrap_or(b.len());
    let p2 = if lim >= 16 { memchr2(b'"', b'\'', &b[..lim]) } else { b[..lim].iter().position(|&c| c == b'"' || c == b'\'') };
    p2.or(p1)
  } else {
    find_html_swar::<true>(b)
  };
  if let Some(p) = first {
    write_escaped_html_from::<true>(s, p, o);
  } else {
    o.push_str(s);
  }
}

#[inline(always)]
fn is_ls_or_ps(b: &[u8], pos: usize) -> bool {
  b.get(pos + 1) == Some(&0x80) && matches!(b.get(pos + 2), Some(0xA8 | 0xA9))
}

#[cold]
#[inline(never)]
fn find_ls_or_ps_from(b: &[u8], first_e2: usize, lim: usize) -> Option<usize> {
  if is_ls_or_ps(b, first_e2) {
    return Some(first_e2);
  }
  let mut off = first_e2 + 1;
  while let Some(rel) = memchr(0xE2, &b[off..lim]) {
    let pos = off + rel;
    if is_ls_or_ps(b, pos) {
      return Some(pos);
    }
    off = pos + 1;
  }
  None
}

#[inline]
fn find_script_json_first(b: &[u8]) -> Option<usize> {
  if b.len() >= 64 {
    let p1 = memchr3(b'&', b'<', b'>', b);
    let lim = p1.unwrap_or(b.len());
    if let Some(rel) = memchr(0xE2, &b[..lim])
      && let Some(pos) = find_ls_or_ps_from(b, rel, lim)
    {
      return Some(pos);
    }
    return p1;
  }
  let (chunks, rem) = b.as_chunks::<8>();
  let mut base = 0usize;
  for chunk in chunks {
    let mut m = swar_script_json_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      let c = b[pos];
      if c != 0xE2 || is_ls_or_ps(b, pos) {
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

// Script JSON escapes for '&' (6), '<' (28), '>' (30) indexed by `c & 31`.
const SCRIPT_JSON_ENTITIES: [&[u8; 6]; 32] = {
  let mut t = [b"\\u003e"; 32];
  t[(b'&' & 31) as usize] = b"\\u0026";
  t[(b'<' & 31) as usize] = b"\\u003c";
  t[(b'>' & 31) as usize] = b"\\u003e";
  t
};

#[cold]
#[inline(never)]
fn escape_script_json_from(s: &str, p: usize) -> Cow<'_, str> {
  let b = s.as_bytes();
  let mut o: Vec<u8> = Vec::with_capacity(b.len().saturating_add((b.len() >> 1).max(32)));
  if p > 0 {
    o.extend_from_slice(&b[..p]);
  }
  let mut last = if b[p] == 0xE2 {
    o.extend_from_slice(if b[p + 2] == 0xA8 { b"\\u2028" } else { b"\\u2029" });
    p + 3
  } else {
    o.extend_from_slice(SCRIPT_JSON_ENTITIES[(b[p] & 31) as usize]);
    p + 1
  };
  let (chunks, rem) = b[last..].as_chunks::<8>();
  let mut base = last;
  for chunk in chunks {
    let mut m = swar_script_json_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      m &= m - 1;
      let c = b[pos];
      if c != 0xE2 {
        if last < pos {
          o.extend_from_slice(&b[last..pos]);
        }
        o.extend_from_slice(SCRIPT_JSON_ENTITIES[(c & 31) as usize]);
        last = pos + 1;
      } else if is_ls_or_ps(b, pos) {
        if last < pos {
          o.extend_from_slice(&b[last..pos]);
        }
        o.extend_from_slice(if b[pos + 2] == 0xA8 { b"\\u2028" } else { b"\\u2029" });
        last = pos + 3;
      }
    }
    base += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    let pos = base + j;
    if matches!(c, b'&' | b'<' | b'>') {
      if last < pos {
        o.extend_from_slice(&b[last..pos]);
      }
      o.extend_from_slice(SCRIPT_JSON_ENTITIES[(c & 31) as usize]);
      last = pos + 1;
    } else if c == 0xE2 && is_ls_or_ps(b, pos) {
      if last < pos {
        o.extend_from_slice(&b[last..pos]);
      }
      o.extend_from_slice(if b[pos + 2] == 0xA8 { b"\\u2028" } else { b"\\u2029" });
      last = pos + 3;
    }
  }
  if last < b.len() {
    o.extend_from_slice(&b[last..]);
  }
  match String::from_utf8(o) {
    Ok(valid) => Cow::Owned(valid),
    Err(_) => Cow::Borrowed(s),
  }
}

pub fn escape_script_json(s: &str) -> Cow<'_, str> {
  match find_script_json_first(s.as_bytes()) {
    None => Cow::Borrowed(s),
    Some(p) => escape_script_json_from(s, p),
  }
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
pub fn write_escaped_style(s: &str, o: &mut String) {
  let b = s.as_bytes();
  if let Some(first) = memchr(b'<', b) {
    if b.get(first + 1) == Some(&b'/') {
      write_rep(s, first, o, find_style_close, |_, _, dst| {
        dst.push_str("<\\/");
        2
      });
      return;
    }
    if let Some(f) = find_style_close(s, first + 1) {
      write_rep(s, f, o, find_style_close, |_, _, dst| {
        dst.push_str("<\\/");
        2
      });
      return;
    }
  }
  o.push_str(s);
}

#[cold]
#[inline(never)]
fn escape_style_from(s: &str, first: usize) -> Cow<'_, str> {
  let b = s.as_bytes();
  let found = if b.get(first + 1) == Some(&b'/') { Some(first) } else { find_style_close(s, first + 1) };
  match found {
    None => Cow::Borrowed(s),
    Some(f) => {
      let mut o = String::with_capacity(s.len() + 8);
      write_rep(s, f, &mut o, find_style_close, |_, _, dst| {
        dst.push_str("<\\/");
        2
      });
      Cow::Owned(o)
    }
  }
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
    write_rep(s, f, o, find_template_close, |_, _, dst| {
      dst.push_str("&lt;");
      1
    });
  } else {
    o.push_str(s);
  }
}

#[inline]
pub fn escape_template(s: &str) -> Cow<'_, str> {
  match find_template_close(s, 0) {
    None => Cow::Borrowed(s),
    Some(f) => {
      let mut o = String::with_capacity(s.len() + 8);
      write_rep(s, f, &mut o, find_template_close, |_, _, dst| {
        dst.push_str("&lt;");
        1
      });
      Cow::Owned(o)
    }
  }
}
