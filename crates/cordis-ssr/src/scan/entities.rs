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
/// Decodes a known ASCII HTML named character reference (without leading `&` or trailing `;`).
#[inline(always)]
pub fn decode_named_entity(ent: &[u8]) -> Option<u8> {
  Some(match ent {
    [a, b] => match [a | 0x20, b | 0x20] {
      [b'l', b't'] => b'<',
      [b'g', b't'] => b'>',
      _ => return None,
    },
    [a, b, c] => match [a | 0x20, b | 0x20, c | 0x20] {
      [b'a', b'm', b'p'] => b'&',
      [b't', b'a', b'b'] => b'\t',
      [b's', b'o', b'l'] => b'/',
      _ => return None,
    },
    [a, b, c, d] => match [a | 0x20, b | 0x20, c | 0x20, d | 0x20] {
      [b'q', b'u', b'o', b't'] => b'"',
      [b'a', b'p', b'o', b's'] => b'\'',
      [b'p', b'l', b'u', b's'] => b'+',
      [b'b', b's', b'o', b'l'] => b'\\',
      [b'd', b'a', b's', b'h'] => b'-',
      _ => return None,
    },
    [a, b, c, d, e] if [a | 0x20, b | 0x20, c | 0x20, d | 0x20, e | 0x20] == *b"colon" => b':',
    [a, b, c, d, e, f] => match [a | 0x20, b | 0x20, c | 0x20, d | 0x20, e | 0x20, f | 0x20] {
      [b'h', b'y', b'p', b'h', b'e', b'n'] => b'-',
      [b'd', b'o', b'l', b'l', b'a', b'r'] => b'$',
      [b'l', b'o', b'w', b'b', b'a', b'r'] => b'_',
      _ => return None,
    },
    [a, b, c, d, e, f, g] if [a | 0x20, b | 0x20, c | 0x20, d | 0x20, e | 0x20, f | 0x20, g | 0x20] == *b"newline" => b'\n',
    _ => return None,
  })
}
#[inline(always)]
pub(super) fn parse_num_entity<const HEX: bool>(rb: &[u8]) -> (usize, u32, bool) {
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
fn find_next_amp(b: &[u8]) -> Option<usize> {
  memchr(b'&', b)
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
    let Some(i) = find_next_amp(&sb[pos..]) else {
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
