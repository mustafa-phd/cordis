use crate::sanitize::has_ascii_prefix;
use cordis_integrity::HEX_LOWER;
use memchr::{memchr, memchr2, memchr3};
pub use memchr::{memchr as find_byte, memchr2 as find_byte2, memchr3 as find_byte3};
use std::{borrow::Cow, prelude::v1::*};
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
///
/// Callers must build `mask` from words loaded with [`u64::from_le_bytes`] (not
/// [`u64::from_ne_bytes`]) so that lane `0` always corresponds to byte `0` on both little-endian
/// and big-endian targets.
#[inline(always)]
pub const fn first_mask_offset(mask: u64) -> usize {
  (mask.trailing_zeros() >> 3) as usize
}
#[inline(always)]
const fn swar_js_mask(w: u64) -> u64 {
  has_zero_byte(w & 0xE0E0_E0E0_E0E0_E0E0)
    | has_zero_byte((w & 0xFBFB_FBFB_FBFB_FBFB) ^ 0x2222_2222_2222_2222)
    | has_zero_byte((w & 0xFDFD_FDFD_FDFD_FDFD) ^ 0x3C3C_3C3C_3C3C_3C3C)
    | has_zero_byte(w ^ 0x5C5C_5C5C_5C5C_5C5C)
    | has_zero_byte(w ^ 0xE2E2_E2E2_E2E2_E2E2)
}
trait EscapeSpec {
  fn is_dirty(c: u8) -> bool;
  fn swar_mask(w: u64) -> u64;
}
trait HtmlEscapeSpec: EscapeSpec {
  const ATTR: bool;
  fn push_escaped(c: u8, o: &mut String);
}
struct HtmlTextSpec;
impl EscapeSpec for HtmlTextSpec {
  #[inline(always)]
  fn is_dirty(c: u8) -> bool {
    ((c & 0xFD) == 0x3C) | (c == b'&')
  }
  #[inline(always)]
  fn swar_mask(w: u64) -> u64 {
    swar_text_mask(w)
  }
}
impl HtmlEscapeSpec for HtmlTextSpec {
  const ATTR: bool = false;
  #[inline(always)]
  fn push_escaped(c: u8, o: &mut String) {
    match c {
      b'&' => o.push_str("&amp;"),
      b'<' => o.push_str("&lt;"),
      _ => o.push_str("&gt;"),
    }
  }
}
struct HtmlAttrSpec;
impl EscapeSpec for HtmlAttrSpec {
  #[inline(always)]
  fn is_dirty(c: u8) -> bool {
    ((c & 0xFE) == 0x26) | ((c & 0xFD) == 0x3C) | (c == b'"')
  }
  #[inline(always)]
  fn swar_mask(w: u64) -> u64 {
    swar_attr_mask(w)
  }
}
impl HtmlEscapeSpec for HtmlAttrSpec {
  const ATTR: bool = true;
  #[inline(always)]
  fn push_escaped(c: u8, o: &mut String) {
    match c {
      b'&' => o.push_str("&amp;"),
      b'<' => o.push_str("&lt;"),
      b'>' => o.push_str("&gt;"),
      b'"' => o.push_str("&quot;"),
      _ => o.push_str("&#39;"),
    }
  }
}
struct JsStringSpec;
impl EscapeSpec for JsStringSpec {
  #[inline(always)]
  fn is_dirty(c: u8) -> bool {
    ((c & 0xE0) == 0) | ((c & 0xFB) == 0x22) | ((c & 0xFD) == 0x3C) | (c == b'\\') | (c == 0xE2)
  }
  #[inline(always)]
  fn swar_mask(w: u64) -> u64 {
    swar_js_mask(w)
  }
}
trait SwarEmitSpec: EscapeSpec {
  fn emit_dirty(s: &str, b: &[u8], pos: usize, last: &mut usize, o: &mut String);
}
impl<S: HtmlEscapeSpec> SwarEmitSpec for S {
  #[inline(always)]
  fn emit_dirty(s: &str, b: &[u8], pos: usize, last: &mut usize, o: &mut String) {
    push_clean_seg(s, b, *last, pos, o);
    S::push_escaped(b[pos], o);
    *last = pos + 1;
  }
}
impl SwarEmitSpec for JsStringSpec {
  #[inline(always)]
  fn emit_dirty(s: &str, b: &[u8], pos: usize, last: &mut usize, o: &mut String) {
    push_js_esc(s, b, pos, last, o);
  }
}
#[inline(always)]
const fn swar_script_json_mask(w: u64) -> u64 {
  swar_text_mask(w) | has_zero_byte(w ^ 0xE2E2_E2E2_E2E2_E2E2)
}
struct ScriptJsonSpec;
impl EscapeSpec for ScriptJsonSpec {
  #[inline(always)]
  fn is_dirty(c: u8) -> bool {
    HtmlTextSpec::is_dirty(c) | (c == 0xE2)
  }
  #[inline(always)]
  fn swar_mask(w: u64) -> u64 {
    swar_script_json_mask(w)
  }
}
impl SwarEmitSpec for ScriptJsonSpec {
  #[inline(always)]
  fn emit_dirty(s: &str, b: &[u8], pos: usize, last: &mut usize, o: &mut String) {
    push_script_json_esc(s, b, pos, last, o);
  }
}
#[cold]
#[inline(never)]
fn emit_dirty_swar_tail<S: SwarEmitSpec>(s: &str, mut last: usize, base: usize, o: &mut String) {
  let b = s.as_bytes();
  for (j, &c) in b[base..].iter().enumerate() {
    if S::is_dirty(c) {
      S::emit_dirty(s, b, base + j, &mut last, o);
    }
  }
  if last < b.len() {
    o.push_str(&s[last..]);
  }
}
#[inline(always)]
fn emit_dirty_swar_8<S: SwarEmitSpec>(s: &str, mut last: usize, mut base: usize, o: &mut String) {
  let b = s.as_bytes();
  let (chunks, rem) = b[base..].as_chunks::<8>();
  for chunk in chunks {
    let mut m = S::swar_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      m &= m - 1;
      S::emit_dirty(s, b, pos, &mut last, o);
    }
    base += 8;
  }
  if !rem.is_empty() && rem.iter().any(|&c| S::is_dirty(c)) {
    emit_dirty_swar_tail::<S>(s, last, base, o);
  } else if last < b.len() {
    o.push_str(&s[last..]);
  }
}
#[inline(always)]
fn for_each_dirty_swar_8<S: EscapeSpec>(b: &[u8], start: usize, mut on_dirty: impl FnMut(usize)) {
  let (chunks, rem) = b[start..].as_chunks::<8>();
  let mut base = start;
  for chunk in chunks {
    let mut m = S::swar_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = base + first_mask_offset(m);
      m &= m - 1;
      on_dirty(pos);
    }
    base += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    if S::is_dirty(c) {
      on_dirty(base + j);
    }
  }
}
#[inline(always)]
fn find_dirty_swar_8_matching<S: EscapeSpec>(b: &[u8], mut pred: impl FnMut(usize) -> bool) -> Option<usize> {
  let (chunks, rem) = b.as_chunks::<8>();
  let mut off = 0usize;
  for chunk in chunks {
    let mut m = S::swar_mask(u64::from_le_bytes(*chunk));
    while m != 0 {
      let pos = off + first_mask_offset(m);
      if pred(pos) {
        return Some(pos);
      }
      m &= m - 1;
    }
    off += 8;
  }
  for (j, &c) in rem.iter().enumerate() {
    if S::is_dirty(c) && pred(off + j) {
      return Some(off + j);
    }
  }
  None
}
#[inline(always)]
fn simd_dirty_16<S: EscapeSpec>(chunk: &[u8; 16]) -> bool {
  let mut m = [0u8; 16];
  for i in 0..16 {
    m[i] = u8::from(S::is_dirty(chunk[i]));
  }
  m != [0u8; 16]
}
#[inline(always)]
fn find_in_dirty_chunk_16<S: EscapeSpec>(chunk: &[u8; 16]) -> usize {
  let lo = u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]);
  let m_lo = S::swar_mask(lo);
  if m_lo != 0 {
    return first_mask_offset(m_lo);
  }
  let hi = u64::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15]]);
  8 + first_mask_offset(S::swar_mask(hi))
}
#[inline(always)]
fn find_dirty_simd_16<S: EscapeSpec>(b: &[u8]) -> Option<usize> {
  let (chunks, rem) = b.as_chunks::<16>();
  let mut off = 0usize;
  for chunk in chunks {
    if simd_dirty_16::<S>(chunk) {
      return Some(off + find_in_dirty_chunk_16::<S>(chunk));
    }
    off += 16;
  }
  if !rem.is_empty()
    && let Some(tail) = b.last_chunk::<16>()
    && simd_dirty_16::<S>(tail)
  {
    return Some((b.len() - 16) + find_in_dirty_chunk_16::<S>(tail));
  }
  None
}
#[inline(always)]
fn find_dirty_swar_8<S: EscapeSpec>(b: &[u8]) -> Option<usize> {
  let (chunks, rem) = b.as_chunks::<8>();
  let mut off = 0usize;
  for chunk in chunks {
    let m = S::swar_mask(u64::from_le_bytes(*chunk));
    if m != 0 {
      return Some(off + first_mask_offset(m));
    }
    off += 8;
  }
  if !rem.is_empty() {
    if let Some(tail) = b.last_chunk::<8>() {
      let m = S::swar_mask(u64::from_le_bytes(*tail));
      if m != 0 {
        return Some((b.len() - 8) + first_mask_offset(m));
      }
      return None;
    }
    return rem.iter().position(|&c| S::is_dirty(c)).map(|j| off + j);
  }
  None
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
fn write_escaped_html_from<S: HtmlEscapeSpec>(s: &str, p: usize, o: &mut String) {
  let b = s.as_bytes();
  let need = b.len().saturating_add(b.len().max(32));
  if o.capacity() - o.len() < need {
    o.reserve(need);
  }
  if p > 0 {
    o.push_str(&s[..p]);
  }
  S::push_escaped(b[p], o);
  emit_dirty_swar_8::<S>(s, p + 1, p + 1, o);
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
      HtmlAttrSpec::push_escaped(c, o);
      last = i + 1;
      i += 1;
    }
    let Some(rel) = find_attr_escape(&b[i..]) else { break };
    i += rel;
  }
  o.push_str(&s[last..]);
}
#[inline(always)]
fn find_html_escape<S: HtmlEscapeSpec>(b: &[u8]) -> Option<usize> {
  if b.len() < 16 {
    find_dirty_swar_8::<S>(b)
  } else if b.len() < 128 {
    find_dirty_simd_16::<S>(b)
  } else if !S::ATTR {
    memchr3(b'&', b'<', b'>', b)
  } else {
    match memchr3(b'&', b'<', b'>', b) {
      None => memchr2(b'"', b'\'', b),
      Some(p1) => Some(memchr2(b'"', b'\'', &b[..p1]).unwrap_or(p1)),
    }
  }
}
#[inline(always)]
fn push_js_esc(s: &str, b: &[u8], pos: usize, last: &mut usize, out: &mut String) {
  let c = b[pos];
  let (rep, step) = match c {
    b'"' => ("\\\"", 1),
    b'\\' => ("\\\\", 1),
    b'\n' => ("\\n", 1),
    b'\r' => ("\\r", 1),
    b'\t' => ("\\t", 1),
    b'<' => ("\\u003c", 1),
    b'>' => ("\\u003e", 1),
    b'&' => ("\\u0026", 1),
    0xE2 if is_ls_or_ps(b, pos) => (if b[pos + 2] == 0xA8 { "\\u2028" } else { "\\u2029" }, 3),
    0x00..=0x1F => {
      if *last < pos {
        out.push_str(&s[*last..pos]);
      }
      out.push_str("\\u00");
      out.push(HEX_LOWER[(c >> 4) as usize] as char);
      out.push(HEX_LOWER[(c & 0x0f) as usize] as char);
      *last = pos + 1;
      return;
    }
    _ => return,
  };
  push_clean_seg(s, b, *last, pos, out);
  out.push_str(rep);
  *last = pos + step;
}
#[inline(never)]
fn write_js_escaped_from(s: &str, first: usize, out: &mut String) {
  let b = s.as_bytes();
  let extra = (b.len() - first) / 4 + 16;
  out.reserve(b.len().saturating_add(extra).saturating_add(2));
  out.push('"');
  let mut last = 0usize;
  push_js_esc(s, b, first, &mut last, out);
  let start = (first + 1).max(last);
  emit_dirty_swar_8::<JsStringSpec>(s, last, start, out);
  out.push('"');
}
/// Writes `s` as a double-quoted, script-safe JS string literal using the unified SIMD/SWAR scanner.
#[inline]
pub(crate) fn write_js_escaped_string(s: &str, out: &mut String) {
  let b = s.as_bytes();
  let first = if b.len() < 16 { find_dirty_swar_8::<JsStringSpec>(b) } else { find_dirty_simd_16::<JsStringSpec>(b) };
  if let Some(first) = first {
    write_js_escaped_from(s, first, out);
  } else {
    out.reserve(s.len().saturating_add(2));
    out.push('"');
    out.push_str(s);
    out.push('"');
  }
}
/// SIMD/SWAR hybrid search for the first HTML text byte requiring escaping (`&`, `<`, `>`).
#[inline]
pub fn find_text_escape(b: &[u8]) -> Option<usize> {
  find_html_escape::<HtmlTextSpec>(b)
}
/// SIMD/SWAR hybrid search for the first HTML attribute byte requiring escaping (`&`, `<`, `>`, `"`, `'`).
#[inline]
pub fn find_attr_escape(b: &[u8]) -> Option<usize> {
  find_html_escape::<HtmlAttrSpec>(b)
}
#[inline]
pub fn write_escaped_text(s: &str, o: &mut String) {
  if let Some(p) = find_html_escape::<HtmlTextSpec>(s.as_bytes()) { write_escaped_html_from::<HtmlTextSpec>(s, p, o) } else { o.push_str(s) }
}
#[inline]
pub fn escape_text(s: &str) -> Cow<'_, str> {
  escape_html::<HtmlTextSpec>(s)
}
#[inline]
pub fn write_escaped_attr(s: &str, o: &mut String) {
  if let Some(p) = find_html_escape::<HtmlAttrSpec>(s.as_bytes()) { write_escaped_html_from::<HtmlAttrSpec>(s, p, o) } else { o.push_str(s) }
}
/// Escapes an HTML attribute value (`&`, `<`, `>`, `"`, `'`), borrowing `s` when clean.
#[inline]
pub fn escape_attr(s: &str) -> Cow<'_, str> {
  escape_html::<HtmlAttrSpec>(s)
}
#[inline(always)]
fn escape_html<S: HtmlEscapeSpec>(s: &str) -> Cow<'_, str> {
  match find_html_escape::<S>(s.as_bytes()) {
    None => Cow::Borrowed(s),
    Some(p) => {
      let mut o = String::with_capacity(s.len().saturating_add(s.len().max(32)));
      write_escaped_html_from::<S>(s, p, &mut o);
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
fn write_escaped_script_json_from(s: &str, p: usize, o: &mut String) {
  let b = s.as_bytes();
  let need = b.len().saturating_add(b.len().max(32));
  if o.capacity() - o.len() < need {
    o.reserve(need);
  }
  let mut last = 0usize;
  push_script_json_esc(s, b, p, &mut last, o);
  emit_dirty_swar_8::<ScriptJsonSpec>(s, last, last, o);
}
#[inline(always)]
fn find_script_json_swar(b: &[u8]) -> Option<usize> {
  find_dirty_swar_8_matching::<ScriptJsonSpec>(b, |pos| b[pos] != 0xE2 || is_ls_or_ps(b, pos))
}
#[inline(always)]
fn find_script_json_escape(b: &[u8]) -> Option<usize> {
  if b.len() < 64 {
    find_script_json_swar(b)
  } else {
    match memchr3(b'&', b'<', b'>', b) {
      None => memchr(0xE2, b).and_then(|rel| find_ls_or_ps_from(b, rel, b.len())),
      Some(p1) => Some(memchr(0xE2, &b[..p1]).and_then(|rel| find_ls_or_ps_from(b, rel, p1)).unwrap_or(p1)),
    }
  }
}
#[inline(never)]
fn escaped_script_json_len_from(b: &[u8], p: usize) -> usize {
  let mut extra = 0usize;
  let mut add = |i: usize| match b[i] {
    b'&' | b'<' | b'>' => extra = extra.saturating_add(5),
    0xE2 if is_ls_or_ps(b, i) => extra = extra.saturating_add(3),
    _ => {}
  };
  add(p);
  let pos = p + if b[p] == 0xE2 { 3 } else { 1 };
  for_each_dirty_swar_8::<ScriptJsonSpec>(b, pos, add);
  b.len().saturating_add(extra)
}
#[inline]
pub fn escaped_script_json_len(s: &str) -> usize {
  let b = s.as_bytes();
  let Some(p) = find_script_json_escape(b) else { return s.len() };
  escaped_script_json_len_from(b, p)
}
#[cfg(feature = "json")]
#[inline]
pub(crate) fn write_escaped_script_json(s: &str, o: &mut String) {
  match find_script_json_escape(s.as_bytes()) {
    None => o.push_str(s),
    Some(p) => write_escaped_script_json_from(s, p, o),
  }
}
pub fn escape_script_json(s: &str) -> Cow<'_, str> {
  match find_script_json_escape(s.as_bytes()) {
    None => Cow::Borrowed(s),
    Some(p) => {
      let mut o = String::with_capacity(s.len().saturating_add(s.len().max(32)));
      write_escaped_script_json_from(s, p, &mut o);
      Cow::Owned(o)
    }
  }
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
    s[pos..].strip_prefix("</").is_some_and(|a| has_ascii_prefix(a, b"template") && a.as_bytes().get(8).is_none_or(|&c| matches!(c, b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | 0x0C)))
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
escape_pair!(write_escaped_style, escape_style, find_style_close, "<\\/", 2);
