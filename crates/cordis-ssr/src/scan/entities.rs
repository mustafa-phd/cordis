use memchr::memchr;
use std::{borrow::Cow, prelude::v1::*};

#[inline]
pub fn decode_entities(s: &str) -> Cow<'_, str> {
  decode_entities_inner::<false>(s).unwrap_or(Cow::Borrowed(s))
}
#[inline]
pub fn decode_entities_strict(s: &str) -> Option<Cow<'_, str>> {
  decode_entities_inner::<true>(s)
}
/// WHATWG HTML5 §13.2.5.80 Windows-1252 C1 numeric character reference remapping (`0x80..=0x9F`).
const WIN1252_C1: [char; 32] = [
  '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
  '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Decodes a known ASCII HTML named character reference (without leading `&` or trailing `;`),
/// matching WHATWG HTML5 case sensitivity.
#[inline(always)]
pub fn decode_named_entity(ent: &[u8]) -> Option<u8> {
  Some(match ent {
    b"lt" | b"LT" => b'<',
    b"gt" | b"GT" => b'>',
    b"amp" | b"AMP" => b'&',
    b"quot" | b"QUOT" => b'"',
    b"apos" => b'\'',
    b"Tab" => b'\t',
    b"NewLine" => b'\n',
    b"sol" => b'/',
    b"bsol" => b'\\',
    b"plus" => b'+',
    b"colon" => b':',
    b"dollar" => b'$',
    b"lowbar" => b'_',
    b"dash" | b"hyphen" => b'-',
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
        if !overflow && val > 0 && val < 0x80 {
          out.push(val as u8 as char);
        } else if !overflow && (0x80..=0x9F).contains(&val) {
          out.push(WIN1252_C1[(val - 0x80) as usize]);
        } else {
          out.push(if !overflow && val > 0 { char::from_u32(val).unwrap_or('\u{FFFD}') } else { '\u{FFFD}' });
        }
        adv = idx + usize::from(rb.get(idx) == Some(&b';'));
      }
    } else if STRICT && rb.first().is_some_and(u8::is_ascii_alphabetic) {
      let len = rb.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
      if rb.get(len) == Some(&b';') {
        out.push(decode_named_entity(&rb[..len])? as char);
        adv = len + 1;
      }
    } else if !STRICT {
      let max = rb.len().min(8);
      let mut k = 0;
      while k < max && rb[k] != b';' {
        k += 1;
      }
      if k < max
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
    let Some(i) = memchr(b'&', &sb[pos..]) else {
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
