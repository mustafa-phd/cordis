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

pub(crate) fn write_attr(o: &mut String, name: &str, val: &str) {
  o.extend([" ", name, "=\""]);
  write_escaped_attr(val, o);
  o.push('"');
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
fn esc_byte(s: &str, p: usize, o: &mut String) -> usize {
  o.push_str(match s.as_bytes()[p] {
    b'&' => "&amp;",
    b'<' => "&lt;",
    b'>' => "&gt;",
    b'"' => "&quot;",
    _ => "&#39;",
  });
  1
}

#[inline]
fn find_two_cursor(b: &[u8], find_b: impl Fn(&[u8], usize, usize) -> Option<usize>) -> Option<(Option<usize>, Option<usize>)> {
  let next_a = memchr3(b'&', b'<', b'>', b);
  let next_b = find_b(b, 0, next_a.unwrap_or(b.len()));
  (next_a.is_some() || next_b.is_some()).then_some((next_a, next_b))
}

#[inline]
fn write_two_cursor(
  s: &str, mut next_a: Option<usize>, mut next_b: Option<usize>, o: &mut String, find_b: impl Fn(&[u8], usize, usize) -> Option<usize>, emit: impl Fn(&str, usize, &mut String) -> usize,
) {
  let b = s.as_bytes();
  o.reserve(s.len().saturating_add(8));
  let mut last = 0;
  loop {
    let (pos, hit_b) = match (next_b, next_a) {
      (Some(pb), _) => (pb, true),
      (None, Some(pa)) => (pa, false),
      (None, None) => break,
    };
    o.push_str(&s[last..pos]);
    last = pos + emit(s, pos, o);
    if !hit_b {
      next_a = memchr3(b'&', b'<', b'>', &b[last..]).map(|r| last + r);
    }
    next_b = find_b(b, last, next_a.unwrap_or(b.len()));
  }
  o.push_str(&s[last..]);
}

#[inline]
fn find_attr_quotes(b: &[u8], i: usize, limit: usize) -> Option<usize> {
  memchr2(b'"', b'\'', &b[i..limit]).map(|r| i + r)
}

pub fn write_escaped_attr(s: &str, o: &mut String) {
  if let Some((a, b)) = find_two_cursor(s.as_bytes(), find_attr_quotes) {
    write_two_cursor(s, a, b, o, find_attr_quotes, esc_byte);
  } else {
    o.push_str(s);
  }
}

#[inline]
fn find_line_sep(b: &[u8], mut i: usize, limit: usize) -> Option<usize> {
  while let Some(e2) = memchr(0xE2, &b[i..limit]) {
    let pos = i + e2;
    if b.get(pos + 1) == Some(&0x80) && matches!(b.get(pos + 2), Some(0xA8 | 0xA9)) {
      return Some(pos);
    }
    i = pos + 1;
  }
  None
}

#[inline]
fn esc_script_json_char(s: &str, p: usize, o: &mut String) -> usize {
  let b = s.as_bytes();
  let (rep, len) = match b[p] {
    b'<' => (r"\u003c", 1),
    b'>' => (r"\u003e", 1),
    b'&' => (r"\u0026", 1),
    _ => (if b.get(p + 2) == Some(&0xA8) { r"\u2028" } else { r"\u2029" }, 3),
  };
  o.push_str(rep);
  len
}

pub fn escape_script_json(s: &str) -> Cow<'_, str> {
  find_two_cursor(s.as_bytes(), find_line_sep).map_or(Cow::Borrowed(s), |(a, ls)| {
    let mut o = String::with_capacity(s.len().saturating_add(8));
    write_two_cursor(s, a, ls, &mut o, find_line_sep, esc_script_json_char);
    Cow::Owned(o)
  })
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
  escape_text, write_escaped_text, |s: &str, i: usize| memchr3(b'&', b'<', b'>', &s.as_bytes()[i..]).map(|r| i + r), esc_byte;
  escape_style, write_escaped_style, |s: &str, mut i: usize| { let b = s.as_bytes(); while let Some(r) = memchr(b'<', &b[i..]) { if b.get(i + r + 1) == Some(&b'/') { return Some(i + r); } i += r + 1; } None }, |_, _, o| { o.push_str("<\\/"); 2 };
  escape_template, write_escaped_template, find_template_close, |_, _, o| { o.push_str("&lt;"); 1 };
);
