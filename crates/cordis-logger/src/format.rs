use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::message::{LogValue, Message};
use crate::sink::ExporterConfig;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum OutputFormat {
  #[default]
  Pretty,
  Json,
  Postcard,
}
impl OutputFormat {
  pub fn parse(raw: &str) -> Option<Self> {
    let s = raw.trim();
    [Self::Pretty, Self::Json, Self::Postcard].into_iter().find(|f| s.eq_ignore_ascii_case(f.as_str()))
  }
  pub const fn as_str(self) -> &'static str {
    ["pretty", "json", "postcard"][self as usize]
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum TimestampFormat {
  #[default]
  Iso8601,
  TimeOnly,
  EpochMs,
}

use cordis_integrity::ascii::{DEC_DIGITS_LUT, fmt_i64, fmt_u64};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

#[inline]
const fn swar_has_byte(w: u64, b: u8) -> u64 {
  let x = w ^ (b as u64 * SWAR_LO);
  x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline]
const fn swar_pretty_trigger_mask(w: u64) -> u64 {
  let range = w | w.wrapping_sub(0x21 * SWAR_LO) | w.wrapping_add(SWAR_LO);
  let specials = swar_has_byte(w, b'"') | swar_has_byte(w, b'=') | swar_has_byte(w, b'\\');
  (range | specials) & SWAR_HI
}

#[inline]
const fn swar_pretty_escape_mask(w: u64) -> u64 {
  let range = w | w.wrapping_sub(0x20 * SWAR_LO) | w.wrapping_add(SWAR_LO);
  let specials = swar_has_byte(w, b'"') | swar_has_byte(w, b'\\');
  (range | specials) & SWAR_HI
}

#[cfg(feature = "json")]
#[inline]
const fn swar_json_escape_mask(w: u64) -> u64 {
  let range = w | w.wrapping_sub(0x20 * SWAR_LO);
  let specials = swar_has_byte(w, b'"') | swar_has_byte(w, b'\\');
  (range | specials) & SWAR_HI
}

struct StackBuf<'a> {
  out: &'a mut Vec<u8>,
  buf: [u8; 256],
  pos: usize,
}
impl<'a> StackBuf<'a> {
  #[inline]
  fn new(out: &'a mut Vec<u8>) -> Self {
    Self { out, buf: [0u8; 256], pos: 0 }
  }
  #[cold]
  #[inline(never)]
  fn flush_slow(&mut self) {
    if self.pos > 0 {
      self.out.extend_from_slice(&self.buf[..self.pos]);
      self.pos = 0;
    }
  }
  #[inline]
  fn push(&mut self, b: u8) {
    if self.pos >= self.buf.len() {
      self.flush_slow();
    }
    self.buf[self.pos] = b;
    self.pos += 1;
  }
  #[inline]
  fn extend_from_slice(&mut self, s: &[u8]) {
    let n = s.len();
    if self.pos + n <= self.buf.len() {
      self.buf[self.pos..self.pos + n].copy_from_slice(s);
      self.pos += n;
      return;
    }
    self.extend_slow(s);
  }
  #[cold]
  #[inline(never)]
  fn extend_slow(&mut self, s: &[u8]) {
    if self.pos > 0 {
      self.out.extend_from_slice(&self.buf[..self.pos]);
      self.pos = 0;
    }
    if s.len() <= self.buf.len() {
      self.buf[..s.len()].copy_from_slice(s);
      self.pos = s.len();
    } else {
      self.out.extend_from_slice(s);
    }
  }
  #[inline]
  fn finish(self) {
    if self.pos > 0 {
      self.out.extend_from_slice(&self.buf[..self.pos]);
    }
  }
}

trait ByteSink {
  fn push_byte(&mut self, b: u8);
  fn extend_bytes(&mut self, s: &[u8]);
}
impl ByteSink for Vec<u8> {
  #[inline(always)]
  fn push_byte(&mut self, b: u8) {
    self.push(b);
  }
  #[inline(always)]
  fn extend_bytes(&mut self, s: &[u8]) {
    self.extend_from_slice(s);
  }
}
impl ByteSink for StackBuf<'_> {
  #[inline(always)]
  fn push_byte(&mut self, b: u8) {
    self.push(b);
  }
  #[inline(always)]
  fn extend_bytes(&mut self, s: &[u8]) {
    self.extend_from_slice(s);
  }
}

#[inline]
fn push_u64<S: ByteSink>(buf: &mut S, n: u64) {
  if n < 10 {
    buf.push_byte(b'0' + n as u8);
    return;
  }
  if n < 100 {
    let idx = (n as usize) * 2;
    buf.extend_bytes(&DEC_DIGITS_LUT[idx..idx + 2]);
    return;
  }
  if n < 10_000 {
    let hi = (n / 100) as usize;
    let lo = ((n % 100) as usize) * 2;
    if hi < 10 {
      buf.extend_bytes(&[b'0' + hi as u8, DEC_DIGITS_LUT[lo], DEC_DIGITS_LUT[lo + 1]]);
    } else {
      let h = hi * 2;
      buf.extend_bytes(&[DEC_DIGITS_LUT[h], DEC_DIGITS_LUT[h + 1], DEC_DIGITS_LUT[lo], DEC_DIGITS_LUT[lo + 1]]);
    }
    return;
  }
  let mut tmp = [0u8; 20];
  buf.extend_bytes(fmt_u64(n, &mut tmp));
}

#[inline]
fn push_i64<S: ByteSink>(buf: &mut S, n: i64) {
  if n >= 0 {
    push_u64(buf, n as u64);
    return;
  }
  let mut tmp = [0u8; 21];
  buf.extend_bytes(fmt_i64(n, &mut tmp));
}

#[inline]
fn encode_u_brace(code: u16) -> [u8; 8] {
  [b'\\', b'u', b'{', HEX_LOWER[((code >> 12) & 0x0F) as usize], HEX_LOWER[((code >> 8) & 0x0F) as usize], HEX_LOWER[((code >> 4) & 0x0F) as usize], HEX_LOWER[(code & 0x0F) as usize], b'}']
}

#[derive(Clone, Copy)]
enum Utf8Control {
  C1(u8),
  Bidi(u16),
  LineSep(u16),
}

#[inline]
const fn classify_control_cp(cp: u32, include_line_sep: bool) -> Option<Utf8Control> {
  match cp {
    0x0080..=0x009F => Some(Utf8Control::C1(cp as u8)),
    0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => Some(Utf8Control::Bidi(cp as u16)),
    0x2028..=0x2029 if include_line_sep => Some(Utf8Control::LineSep(cp as u16)),
    _ => None,
  }
}

#[inline]
fn match_utf8_control(bytes: &[u8], i: usize, include_line_sep: bool) -> Option<(Utf8Control, usize)> {
  let (cp, width) = match bytes[i] {
    0xC2 if i + 1 < bytes.len() => (u32::from(bytes[i + 1]), 2),
    0xD8 if i + 1 < bytes.len() => (0x0600 | u32::from(bytes[i + 1] & 0x3F), 2),
    0xE2 if i + 2 < bytes.len() => (0x2000 | (u32::from(bytes[i + 1] & 0x3F) << 6) | u32::from(bytes[i + 2] & 0x3F), 3),
    _ => return None,
  };
  classify_control_cp(cp, include_line_sep).map(|ctrl| (ctrl, width))
}

fn is_pretty_quote_trigger(c: char) -> bool {
  c.is_whitespace() || matches!(c, '=' | '"' | '\\') || (c.is_control() && c != '\t') || classify_control_cp(c as u32, true).is_some()
}

const PRETTY_TRIGGERS: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    if i < 0x20 || i == 0x7F || i == b' ' as usize || i == b'=' as usize || i == b'"' as usize || i == b'\\' as usize {
      t[i] = 1;
    } else if i >= 0x80 {
      t[i] = 2;
    }
    i += 1;
  }
  t
};

fn write_escaped_ascii(out: &mut Vec<u8>, b: u8) {
  match b {
    b'"' => out.extend_from_slice(b"\\\""),
    b'\\' => out.extend_from_slice(b"\\\\"),
    b'\n' => out.extend_from_slice(b"\\n"),
    b'\r' => out.extend_from_slice(b"\\r"),
    0x1B => out.extend_from_slice(b"\\x1b"),
    c => out.extend_from_slice(&encode_u_brace(u16::from(c))),
  }
}

const PRETTY_ESCAPE_SCAN: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 0x20 {
    if i != b'\t' as usize {
      t[i] = 1;
    }
    i += 1;
  }
  t[b'"' as usize] = 1;
  t[b'\\' as usize] = 1;
  t[0x7F] = 1;
  // Lead bytes for C1 (U+0080..=U+009F incl. U+0085), U+061C, U+200E..=200F, U+2028..=202E, U+2066..=2069.
  t[0xC2] = 2;
  t[0xD8] = 2;
  t[0xE2] = 2;
  t
};

#[inline]
fn push_sanitized(out: &mut Vec<u8>, input: &str) {
  if input.is_empty() {
    out.extend_from_slice(b"\"\"");
    return;
  }
  let bytes = input.as_bytes();
  let mut idx = 0usize;
  let (chunks, rem) = bytes.as_chunks::<8>();
  for chunk in chunks {
    let m = swar_pretty_trigger_mask(u64::from_le_bytes(*chunk));
    if m != 0 {
      let hit = idx + (m.trailing_zeros() >> 3) as usize;
      push_sanitized_slow(out, input, bytes, hit, PRETTY_TRIGGERS[bytes[hit] as usize]);
      return;
    }
    idx += 8;
  }
  let mut bad = 0u8;
  for &b in rem {
    bad |= PRETTY_TRIGGERS[b as usize];
  }
  if bad != 0 {
    while idx < bytes.len() {
      let cls = PRETTY_TRIGGERS[bytes[idx] as usize];
      if cls != 0 {
        push_sanitized_slow(out, input, bytes, idx, cls);
        return;
      }
      idx += 1;
    }
  }
  out.extend_from_slice(bytes);
}

#[cold]
#[inline(never)]
fn push_sanitized_slow(out: &mut Vec<u8>, input: &str, bytes: &[u8], idx: usize, cls: u8) {
  let first = if cls == 1 {
    idx
  } else {
    match input[idx..].find(is_pretty_quote_trigger) {
      Some(rel) => idx + rel,
      None => {
        out.extend_from_slice(bytes);
        return;
      }
    }
  };
  out.push(b'"');
  let mut start = 0usize;
  let mut i = first;
  while i < bytes.len() {
    if bytes.len() - i >= 8 {
      let (esc_chunks, _) = bytes[i..].as_chunks::<8>();
      for chunk in esc_chunks {
        let m = swar_pretty_escape_mask(u64::from_le_bytes(*chunk));
        if m != 0 {
          i += (m.trailing_zeros() >> 3) as usize;
          break;
        }
        i += 8;
      }
      if i >= bytes.len() {
        break;
      }
    }
    let b = bytes[i];
    let cls = PRETTY_ESCAPE_SCAN[b as usize];
    if cls == 0 {
      i += 1;
      continue;
    }
    if cls == 1 {
      if start < i {
        out.extend_from_slice(&bytes[start..i]);
      }
      write_escaped_ascii(out, b);
      i += 1;
      start = i;
      continue;
    }
    if let Some((ctrl, width)) = match_utf8_control(bytes, i, true) {
      if start < i {
        out.extend_from_slice(&bytes[start..i]);
      }
      let cp = match ctrl {
        Utf8Control::C1(lo) => u16::from(lo),
        Utf8Control::Bidi(cp) | Utf8Control::LineSep(cp) => cp,
      };
      out.extend_from_slice(&encode_u_brace(cp));
      i += width;
      start = i;
    } else {
      i += if b == 0xE2 { 3 } else { 2 };
    }
  }
  if start < bytes.len() {
    out.extend_from_slice(&bytes[start..]);
  }
  out.push(b'"');
}

#[inline]
fn write_val_pretty(out: &mut Vec<u8>, v: &LogValue) {
  match v {
    LogValue::String(s) => push_sanitized(out, s),
    LogValue::Int(n) => push_i64(out, *n),
    LogValue::Uint(n) => push_u64(out, *n),
    LogValue::Float(f) => {
      let _ = write!(Utf8Buf(out), "{f}");
    }
    LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    LogValue::Null => out.extend_from_slice(b"null"),
  }
}

#[inline]
fn write_pretty(scratch: &mut EncodeScratch, msg: &Message, timestamps: bool, timestamp_format: TimestampFormat, ansi: bool) {
  scratch.buf.reserve(64 + msg.name.len() + msg.args.len() * 24 + msg.bindings.len_hint() * 32);
  if timestamps {
    let ts = msg.ts;
    match timestamp_format {
      TimestampFormat::Iso8601 if scratch.update_civil_ts(ts) => {
        if ansi {
          scratch.buf.extend_from_slice(&scratch.last_iso_ansi);
        } else {
          scratch.buf.extend_from_slice(&scratch.last_iso_plain);
        }
      }
      TimestampFormat::TimeOnly => {
        scratch.update_civil_ts(ts);
        if ansi {
          scratch.buf.extend_from_slice(b"\x1b[2m");
          scratch.buf.extend_from_slice(&scratch.last_iso_plain[11..23]);
          scratch.buf.extend_from_slice(b"\x1b[0m ");
        } else {
          scratch.buf.extend_from_slice(&scratch.last_iso_plain[11..23]);
          scratch.buf.push(b' ');
        }
      }
      TimestampFormat::Iso8601 | TimestampFormat::EpochMs => {
        let len = scratch.update_epoch_ts(ts);
        if ansi {
          scratch.buf.extend_from_slice(b"\x1b[2m");
          scratch.buf.extend_from_slice(&scratch.last_epoch_ts_buf[..len]);
          scratch.buf.extend_from_slice(b"\x1b[0m ");
        } else {
          scratch.buf.extend_from_slice(&scratch.last_epoch_ts_buf[..len]);
          scratch.buf.push(b' ');
        }
      }
    }
  }
  let out = &mut scratch.buf;
  out.extend_from_slice(msg.kind.pretty_badge(ansi).as_bytes());
  push_sanitized(out, &msg.name);
  out.push(b' ');
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      out.push(b' ');
    }
    write_val_pretty(out, arg);
  }
  msg.bindings.for_each_entry(|k, v| {
    out.push(b' ');
    push_sanitized(out, k);
    out.push(b'=');
    write_val_pretty(out, v);
  });
  out.push(b'\n');
}

#[cfg(feature = "json")]
mod json_ser {
  use serde::Serializer as _;

  use super::{HEX_LOWER, StackBuf, TimestampFormat, Utf8Control, encode_u_brace, match_utf8_control, push_i64, push_u64, swar_json_escape_mask};
  use crate::message::{LogValue, Message};

  const JSON_ESCAPE_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
      if i < 0x20 || i == b'"' as usize || i == b'\\' as usize || i >= 0x80 {
        t[i] = 1;
      }
      i += 1;
    }
    t
  };

  #[cold]
  fn non_finite_err() -> String {
    "cannot serialize non-finite float to JSON".into()
  }

  #[inline]
  fn write_json_str(out: &mut StackBuf<'_>, s: &str) {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
      let m = swar_json_escape_mask(u64::from_le_bytes(*chunk));
      if m != 0 {
        write_json_str_escaped(out, bytes, idx + (m.trailing_zeros() >> 3) as usize);
        return;
      }
      idx += 8;
    }
    let mut bad = 0u8;
    for &b in rem {
      bad |= JSON_ESCAPE_LUT[b as usize];
    }
    if bad != 0 {
      while idx < bytes.len() {
        if JSON_ESCAPE_LUT[bytes[idx] as usize] != 0 {
          write_json_str_escaped(out, bytes, idx);
          return;
        }
        idx += 1;
      }
    }
    out.push(b'"');
    out.extend_from_slice(bytes);
    out.push(b'"');
  }

  #[cold]
  #[inline(never)]
  fn write_json_str_escaped(out: &mut StackBuf<'_>, bytes: &[u8], first: usize) {
    out.push(b'"');
    let mut start = 0usize;
    let mut i = first;
    while i < bytes.len() {
      if i > first && bytes.len() - i >= 8 {
        let (chunks, _) = bytes[i..].as_chunks::<8>();
        for chunk in chunks {
          let m = swar_json_escape_mask(u64::from_le_bytes(*chunk));
          if m != 0 {
            i += (m.trailing_zeros() >> 3) as usize;
            break;
          }
          i += 8;
        }
        if i >= bytes.len() {
          break;
        }
      }
      let b = bytes[i];
      if b < 0x80 {
        if b >= 0x20 && b != b'"' && b != b'\\' {
          i += 1;
          continue;
        }
        if start < i {
          out.extend_from_slice(&bytes[start..i]);
        }
        match b {
          b'"' => out.extend_from_slice(b"\\\""),
          b'\\' => out.extend_from_slice(b"\\\\"),
          b'\n' => out.extend_from_slice(b"\\n"),
          b'\r' => out.extend_from_slice(b"\\r"),
          b'\t' => out.extend_from_slice(b"\\t"),
          0x08 => out.extend_from_slice(b"\\b"),
          0x0C => out.extend_from_slice(b"\\f"),
          c => out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(c >> 4) as usize], HEX_LOWER[(c & 0x0F) as usize]]),
        }
        i += 1;
        start = i;
      } else if matches!(b, 0xC2 | 0xD8 | 0xE2) {
        if let Some((ctrl, width)) = match_utf8_control(bytes, i, false) {
          if start < i {
            out.extend_from_slice(&bytes[start..i]);
          }
          match ctrl {
            Utf8Control::C1(lo) => {
              out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(lo >> 4) as usize], HEX_LOWER[(lo & 0x0F) as usize]]);
            }
            Utf8Control::Bidi(cp) | Utf8Control::LineSep(cp) => {
              out.push(b'\\');
              out.extend_from_slice(&encode_u_brace(cp));
            }
          }
          i += width;
          start = i;
        } else {
          i += if b == 0xE2 { 3 } else { 2 };
        }
      } else {
        i += if b < 0xE0 {
          2
        } else if b < 0xF0 {
          3
        } else {
          4
        };
      }
    }
    if start < bytes.len() {
      out.extend_from_slice(&bytes[start..]);
    }
    out.push(b'"');
  }

  #[inline]
  fn write_json_val(out: &mut StackBuf<'_>, v: &LogValue) -> Result<(), ()> {
    match v {
      LogValue::String(s) => write_json_str(out, s),
      LogValue::Int(n) => push_i64(out, *n),
      LogValue::Uint(n) => push_u64(out, *n),
      LogValue::Float(f) => {
        if !f.is_finite() {
          return Err(());
        }
        out.flush_slow();
        if serde_json::Serializer::new(&mut *out.out).serialize_f64(*f).is_err() {
          return Err(());
        }
      }
      LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
      LogValue::Null => out.extend_from_slice(b"null"),
    }
    Ok(())
  }

  pub(super) fn write_json_record(scratch: &mut super::EncodeScratch, msg: &Message, timestamps: bool, timestamp_format: TimestampFormat) -> Result<(), String> {
    enum JsonTs {
      None,
      Iso,
      Time,
      Epoch(usize),
    }
    let ts_kind = if !timestamps {
      JsonTs::None
    } else {
      match timestamp_format {
        TimestampFormat::Iso8601 if scratch.update_civil_ts(msg.ts) => JsonTs::Iso,
        TimestampFormat::TimeOnly => {
          scratch.update_civil_ts(msg.ts);
          JsonTs::Time
        }
        TimestampFormat::Iso8601 | TimestampFormat::EpochMs => JsonTs::Epoch(scratch.update_epoch_ts(msg.ts)),
      }
    };
    let base = scratch.buf.len();
    let mut sb = StackBuf::new(&mut scratch.buf);
    sb.extend_from_slice(b"{\"sn\":");
    push_u64(&mut sb, msg.sn);
    match ts_kind {
      JsonTs::None => {}
      JsonTs::Iso => {
        sb.extend_from_slice(b",\"ts\":\"");
        sb.extend_from_slice(&scratch.last_iso_plain[..24]);
        sb.push(b'"');
      }
      JsonTs::Time => {
        sb.extend_from_slice(b",\"ts\":\"");
        sb.extend_from_slice(&scratch.last_iso_plain[11..23]);
        sb.push(b'"');
      }
      JsonTs::Epoch(len) => {
        sb.extend_from_slice(b",\"ts\":");
        sb.extend_from_slice(&scratch.last_epoch_ts_buf[..len]);
      }
    }
    sb.extend_from_slice(b",\"name\":");
    write_json_str(&mut sb, &msg.name);
    sb.extend_from_slice(b",\"type\":\"");
    sb.extend_from_slice(msg.kind.as_str().as_bytes());
    sb.extend_from_slice(b"\",\"level\":");
    if msg.level < 10 {
      sb.push(b'0' + msg.level);
    } else {
      push_u64(&mut sb, u64::from(msg.level));
    }
    sb.extend_from_slice(b",\"args\":[");
    for (i, v) in msg.args.iter().enumerate() {
      if i > 0 {
        sb.push(b',');
      }
      if write_json_val(&mut sb, v).is_err() {
        scratch.buf.truncate(base);
        return Err(non_finite_err());
      }
    }
    sb.extend_from_slice(b"],\"bindings\":{");
    let mut first = true;
    let res = msg.bindings.try_for_each_entry(|k, v| {
      if !first {
        sb.push(b',');
      }
      first = false;
      write_json_str(&mut sb, k);
      sb.push(b':');
      write_json_val(&mut sb, v)
    });
    if res.is_err() {
      scratch.buf.truncate(base);
      return Err(non_finite_err());
    }
    sb.extend_from_slice(b"}}\n");
    sb.finish();
    Ok(())
  }
}

#[inline]
fn push_varint_u64(out: &mut StackBuf<'_>, mut v: u64) {
  if v < 0x80 {
    out.push(v as u8);
    return;
  }
  let mut buf = [0u8; 10];
  let mut i = 0usize;
  while v >= 0x80 {
    buf[i] = (v as u8) | 0x80;
    v >>= 7;
    i += 1;
  }
  buf[i] = v as u8;
  out.extend_from_slice(&buf[..=i]);
}

#[inline]
fn push_postcard_str(out: &mut StackBuf<'_>, s: &str) {
  let b = s.as_bytes();
  push_varint_u64(out, b.len() as u64);
  out.extend_from_slice(b);
}

#[inline]
fn push_postcard_val(out: &mut StackBuf<'_>, v: &LogValue) {
  match v {
    LogValue::String(s) => {
      out.push(0);
      push_postcard_str(out, s);
    }
    LogValue::Int(n) => {
      out.push(1);
      push_varint_u64(out, ((*n << 1) ^ (*n >> 63)) as u64);
    }
    LogValue::Uint(n) => {
      out.push(2);
      push_varint_u64(out, *n);
    }
    LogValue::Float(f) => {
      out.push(3);
      out.extend_from_slice(&f.to_le_bytes());
    }
    LogValue::Bool(b) => {
      out.extend_from_slice(&[4, u8::from(*b)]);
    }
    LogValue::Null => {
      out.push(5);
    }
  }
}

fn write_postcard_record(out: &mut Vec<u8>, msg: &Message) -> Result<(), String> {
  let base = out.len();
  let mut sb = StackBuf::new(out);
  sb.extend_from_slice(&[0u8; 4]);
  push_varint_u64(&mut sb, msg.sn);
  push_varint_u64(&mut sb, msg.ts);
  push_postcard_str(&mut sb, &msg.name);
  sb.extend_from_slice(&[msg.kind as u8, msg.level]);
  push_varint_u64(&mut sb, msg.args.len() as u64);
  for v in &msg.args {
    push_postcard_val(&mut sb, v);
  }
  push_varint_u64(&mut sb, msg.bindings.len() as u64);
  msg.bindings.for_each_entry(|k, v| {
    push_postcard_str(&mut sb, k);
    push_postcard_val(&mut sb, v);
  });
  sb.finish();
  let Ok(len) = u32::try_from(out.len() - base - 4) else {
    out.truncate(base);
    return Err("postcard frame > u32".to_owned());
  };
  out[base..base + 4].copy_from_slice(&len.to_be_bytes());
  Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FormatOptions {
  pub format: OutputFormat,
  pub timestamps: bool,
  pub timestamp_format: TimestampFormat,
  pub ansi: bool,
}
impl FormatOptions {
  pub const fn from_config(cfg: &ExporterConfig) -> Self {
    Self { format: cfg.format, timestamps: cfg.timestamps, timestamp_format: cfg.timestamp_format, ansi: cfg.ansi }
  }
}

struct Utf8Buf<'a>(&'a mut Vec<u8>);
impl fmt::Write for Utf8Buf<'_> {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    self.0.extend_from_slice(s.as_bytes());
    Ok(())
  }
}

pub struct EncodeScratch {
  pub(crate) buf: Vec<u8>,
  last_day: u64,
  last_day_valid: bool,
  last_sec_start: u64,
  last_ts: u64,
  has_ts: bool,
  last_iso_plain: [u8; 25],
  last_iso_ansi: [u8; 33],
  last_epoch_ts: u64,
  has_epoch_ts: bool,
  last_epoch_ts_len: u8,
  last_epoch_ts_buf: [u8; 20],
}
impl Default for EncodeScratch {
  fn default() -> Self {
    Self::new(0)
  }
}
impl EncodeScratch {
  const fn new_const() -> Self {
    Self {
      buf: Vec::new(),
      last_day: u64::MAX,
      last_day_valid: false,
      last_sec_start: 0,
      last_ts: 0,
      has_ts: false,
      last_iso_plain: *b"1970-01-01T00:00:00.000Z ",
      last_iso_ansi: *b"\x1b[2m1970-01-01T00:00:00.000Z\x1b[0m ",
      last_epoch_ts: 0,
      has_epoch_ts: false,
      last_epoch_ts_len: 0,
      last_epoch_ts_buf: [0u8; 20],
    }
  }
  #[inline]
  fn update_civil_ts(&mut self, ts: u64) -> bool {
    if !self.has_ts || ts != self.last_ts {
      let ms = if self.has_ts && ts.wrapping_sub(self.last_sec_start) < 1_000 {
        (ts - self.last_sec_start) as u32
      } else {
        let day = ts / 86_400_000;
        if day != self.last_day {
          let (y, mo, d) = cordis_core::civil_from_days(day as i64);
          self.last_day = day;
          if (0..=9999).contains(&y) && (1..=12).contains(&mo) && (1..=31).contains(&d) {
            let (yh, yl) = (((y / 100) as usize) * 2, ((y % 100) as usize) * 2);
            let (mi, di) = ((mo as usize) * 2, (d as usize) * 2);
            let ymd = [
              DEC_DIGITS_LUT[yh],
              DEC_DIGITS_LUT[yh + 1],
              DEC_DIGITS_LUT[yl],
              DEC_DIGITS_LUT[yl + 1],
              b'-',
              DEC_DIGITS_LUT[mi],
              DEC_DIGITS_LUT[mi + 1],
              b'-',
              DEC_DIGITS_LUT[di],
              DEC_DIGITS_LUT[di + 1],
            ];
            self.last_iso_plain[..10].copy_from_slice(&ymd);
            self.last_iso_ansi[4..14].copy_from_slice(&ymd);
            self.last_day_valid = true;
          } else {
            self.last_day_valid = false;
          }
        }
        let day_ms = (ts % 86_400_000) as u32;
        let (secs, ms) = (day_ms / 1_000, day_ms % 1_000);
        let (h, m, s) = ((secs / 3_600) as usize, ((secs % 3_600) / 60) as usize, (secs % 60) as usize);
        let hms = [DEC_DIGITS_LUT[h * 2], DEC_DIGITS_LUT[h * 2 + 1], b':', DEC_DIGITS_LUT[m * 2], DEC_DIGITS_LUT[m * 2 + 1], b':', DEC_DIGITS_LUT[s * 2], DEC_DIGITS_LUT[s * 2 + 1]];
        self.last_iso_plain[11..19].copy_from_slice(&hms);
        self.last_iso_ansi[15..23].copy_from_slice(&hms);
        self.last_sec_start = ts - u64::from(ms);
        self.has_ts = true;
        ms
      };
      let ms_hi = b'0' + (ms / 100) as u8;
      let ms_lo = ((ms % 100) as usize) * 2;
      let ms_bytes = [ms_hi, DEC_DIGITS_LUT[ms_lo], DEC_DIGITS_LUT[ms_lo + 1]];
      self.last_iso_plain[20..23].copy_from_slice(&ms_bytes);
      self.last_iso_ansi[24..27].copy_from_slice(&ms_bytes);
      self.last_ts = ts;
    }
    self.last_day_valid
  }
  #[inline]
  fn update_epoch_ts(&mut self, ts: u64) -> usize {
    if !self.has_epoch_ts || ts != self.last_epoch_ts {
      let mut tmp = [0u8; 20];
      let slice = fmt_u64(ts, &mut tmp);
      self.last_epoch_ts_buf[..slice.len()].copy_from_slice(slice);
      self.last_epoch_ts_len = slice.len() as u8;
      self.last_epoch_ts = ts;
      self.has_epoch_ts = true;
    }
    self.last_epoch_ts_len as usize
  }
  pub fn new(cap: usize) -> Self {
    Self { buf: Vec::with_capacity(cap), ..Self::new_const() }
  }
  #[inline]
  pub fn as_bytes(&self) -> &[u8] {
    &self.buf
  }
  pub fn maybe_shrink(&mut self, max_retain: usize) {
    if self.buf.capacity() > max_retain {
      self.buf.clear();
      self.buf.shrink_to(max_retain.min(4096));
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn with_encoded_record<R>(opts: FormatOptions, msg: &Message, f: impl FnOnce(&[u8]) -> Result<R, String>) -> Result<R, String> {
  use std::cell::RefCell;
  const CALLER_BUF_MAX_RETAIN: usize = 64 * 1024;
  thread_local! {
    static ENCODE_SCRATCH: RefCell<EncodeScratch> = const { RefCell::new(EncodeScratch::new_const()) };
  }
  let mut f = Some(f);
  if let Ok(Some(res)) = ENCODE_SCRATCH.try_with(|cell| {
    let Ok(mut scratch) = cell.try_borrow_mut() else {
      return None;
    };
    let res = match encode_record_into(opts, msg, &mut scratch) {
      Ok(()) => f.take().map(|cb| cb(&scratch.buf)),
      Err(err) => Some(Err(err)),
    };
    scratch.maybe_shrink(CALLER_BUF_MAX_RETAIN);
    res
  }) {
    return res;
  }
  let mut scratch = EncodeScratch::new(256);
  encode_record_into(opts, msg, &mut scratch)?;
  match f.take() {
    Some(cb) => cb(&scratch.buf),
    None => Err("encode callback already consumed".into()),
  }
}

pub(crate) fn encode_record_append(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  match opts.format {
    OutputFormat::Pretty => {
      write_pretty(scratch, msg, opts.timestamps, opts.timestamp_format, opts.ansi);
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      json_ser::write_json_record(scratch, msg, opts.timestamps, opts.timestamp_format)?;
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => return Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => {
      write_postcard_record(&mut scratch.buf, msg)?;
    }
  }
  Ok(())
}

pub fn encode_record_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  scratch.buf.clear();
  encode_record_append(opts, msg, scratch)
}

pub fn encode_record(opts: FormatOptions, msg: &Message) -> Result<Vec<u8>, String> {
  let mut scratch = EncodeScratch::default();
  encode_record_into(opts, msg, &mut scratch)?;
  Ok(scratch.buf)
}
