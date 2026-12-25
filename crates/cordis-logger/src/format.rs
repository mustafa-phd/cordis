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

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

#[inline]
const fn swar_has_byte(w: u64, b: u8) -> u64 {
  let x = w ^ (b as u64 * SWAR_LO);
  x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline]
const fn swar_has_pretty_trigger(w: u64) -> bool {
  let range = w | w.wrapping_sub(0x21 * SWAR_LO) | w.wrapping_add(SWAR_LO);
  let specials = swar_has_byte(w, b'"') | swar_has_byte(w, b'=') | swar_has_byte(w, b'\\');
  ((range | specials) & SWAR_HI) != 0
}

#[inline]
const fn swar_has_pretty_escape(w: u64) -> bool {
  let range = w | w.wrapping_sub(0x20 * SWAR_LO) | w.wrapping_add(SWAR_LO);
  let specials = swar_has_byte(w, b'"') | swar_has_byte(w, b'\\');
  ((range | specials) & SWAR_HI) != 0
}

#[cfg(feature = "json")]
#[inline]
const fn swar_has_utf8_ctrl_lead(w: u64) -> bool {
  (swar_has_byte(w, 0xC2) | swar_has_byte(w, 0xD8) | swar_has_byte(w, 0xE2)) != 0
}

#[inline]
fn push_u64(buf: &mut Vec<u8>, mut n: u64) {
  if n < 10 {
    buf.push(b'0' + n as u8);
    return;
  }
  let mut tmp = [0u8; 20];
  let mut pos = 20;
  while n >= 100 {
    let d = ((n % 100) as usize) * 2;
    n /= 100;
    pos -= 2;
    tmp[pos] = DEC_DIGITS_LUT[d];
    tmp[pos + 1] = DEC_DIGITS_LUT[d + 1];
  }
  if n >= 10 {
    let d = (n as usize) * 2;
    pos -= 2;
    tmp[pos] = DEC_DIGITS_LUT[d];
    tmp[pos + 1] = DEC_DIGITS_LUT[d + 1];
  } else {
    pos -= 1;
    tmp[pos] = b'0' + n as u8;
  }
  buf.extend_from_slice(&tmp[pos..]);
}

#[inline]
fn push_i64(buf: &mut Vec<u8>, n: i64) {
  if n < 0 {
    buf.push(b'-');
    push_u64(buf, n.unsigned_abs());
  } else {
    push_u64(buf, n as u64);
  }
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
fn match_utf8_control(bytes: &[u8], i: usize, include_line_sep: bool) -> Option<(Utf8Control, usize)> {
  match bytes[i] {
    0xC2 if i + 1 < bytes.len() && bytes[i + 1] <= 0x9F => Some((Utf8Control::C1(bytes[i + 1]), 2)),
    0xD8 if i + 1 < bytes.len() && bytes[i + 1] == 0x9C => Some((Utf8Control::Bidi(0x061C), 2)),
    0xE2 if i + 2 < bytes.len() => {
      let (b1, b2) = (bytes[i + 1], bytes[i + 2]);
      if b1 == 0x80 && matches!(b2, 0x8E..=0x8F | 0xAA..=0xAE) {
        Some((Utf8Control::Bidi(0x2000 | u16::from(b2 & 0x3F)), 3))
      } else if include_line_sep && b1 == 0x80 && matches!(b2, 0xA8..=0xA9) {
        Some((Utf8Control::LineSep(0x2000 | u16::from(b2 & 0x3F)), 3))
      } else if b1 == 0x81 && matches!(b2, 0xA6..=0xA9) {
        Some((Utf8Control::Bidi(0x2040 | u16::from(b2 & 0x3F)), 3))
      } else {
        None
      }
    }
    _ => None,
  }
}

fn is_bidi_char(c: char) -> bool {
  matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}
fn is_pretty_unsafe_char(c: char) -> bool {
  (c.is_control() && c != '\t') || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}') || is_bidi_char(c)
}
fn is_pretty_quote_trigger(c: char) -> bool {
  c.is_whitespace() || matches!(c, '=' | '"' | '\\') || is_pretty_unsafe_char(c)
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
  let mut idx = 0;
  let (chunks, _) = bytes.as_chunks::<8>();
  for chunk in chunks {
    if swar_has_pretty_trigger(u64::from_ne_bytes(*chunk)) {
      break;
    }
    idx += 8;
  }
  let first = loop {
    if idx >= bytes.len() {
      out.extend_from_slice(bytes);
      return;
    }
    let cls = PRETTY_TRIGGERS[bytes[idx] as usize];
    if cls != 0 {
      if cls == 1 {
        break idx;
      }
      match input[idx..].find(is_pretty_quote_trigger) {
        Some(rel) => break idx + rel,
        None => {
          out.extend_from_slice(bytes);
          return;
        }
      }
    }
    idx += 1;
  };
  out.push(b'"');
  let mut start = 0usize;
  let mut i = first;
  while i < bytes.len() {
    if bytes.len() - i >= 8 {
      let (esc_chunks, _) = bytes[i..].as_chunks::<8>();
      for chunk in esc_chunks {
        if swar_has_pretty_escape(u64::from_ne_bytes(*chunk)) {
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
fn write_pretty(scratch: &mut EncodeScratch, msg: &Message, timestamps: bool, ansi: bool) {
  scratch.buf.reserve(64 + msg.name.len() + msg.args.len() * 24 + msg.bindings.len_hint() * 32);
  if timestamps {
    let ts = msg.ts;
    let ms = if ts >= scratch.last_sec_start && ts < scratch.last_sec_end {
      (ts - scratch.last_sec_start) as u32
    } else {
      let day_ms = (ts % 86_400_000) as u32;
      let (secs, ms) = (day_ms / 1_000, day_ms % 1_000);
      let (h, m, s) = ((secs / 3_600) as usize, ((secs % 3_600) / 60) as usize, (secs % 60) as usize);
      scratch.last_hms = [DEC_DIGITS_LUT[h * 2], DEC_DIGITS_LUT[h * 2 + 1], b':', DEC_DIGITS_LUT[m * 2], DEC_DIGITS_LUT[m * 2 + 1], b':', DEC_DIGITS_LUT[s * 2], DEC_DIGITS_LUT[s * 2 + 1]];
      let start = ts - u64::from(ms);
      scratch.last_sec_start = start;
      scratch.last_sec_end = start.saturating_add(1_000);
      ms
    };
    let hms = scratch.last_hms;
    let ms_hi = b'0' + (ms / 100) as u8;
    let ms_lo = ((ms % 100) as usize) * 2;
    let (m1, m2) = (DEC_DIGITS_LUT[ms_lo], DEC_DIGITS_LUT[ms_lo + 1]);
    if ansi {
      let ts_ansi = [b'\x1b', b'[', b'2', b'm', hms[0], hms[1], hms[2], hms[3], hms[4], hms[5], hms[6], hms[7], b'.', ms_hi, m1, m2, b'\x1b', b'[', b'0', b'm', b' '];
      scratch.buf.extend_from_slice(&ts_ansi);
    } else {
      let ts_plain = [hms[0], hms[1], hms[2], hms[3], hms[4], hms[5], hms[6], hms[7], b'.', ms_hi, m1, m2, b' '];
      scratch.buf.extend_from_slice(&ts_plain);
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
}

#[cfg(feature = "json")]
mod json_ser {
  use std::io;

  use serde::Serializer as _;

  use super::{HEX_LOWER, Utf8Control, encode_u_brace, match_utf8_control, push_i64, push_u64, swar_has_utf8_ctrl_lead};
  use crate::message::{LogValue, Message};

  struct SanitizingJsonFormatter;
  impl serde_json::ser::Formatter for SanitizingJsonFormatter {
    #[inline]
    fn write_string_fragment<W: ?Sized + io::Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
      let bytes = fragment.as_bytes();
      if bytes.is_ascii() {
        return writer.write_all(bytes);
      }
      let mut start = 0usize;
      let mut i = 0usize;
      while i < bytes.len() {
        if bytes.len() - i >= 8 {
          let (chunks, _) = bytes[i..].as_chunks::<8>();
          for chunk in chunks {
            if swar_has_utf8_ctrl_lead(u64::from_ne_bytes(*chunk)) {
              break;
            }
            i += 8;
          }
          if i >= bytes.len() {
            break;
          }
        }
        let b = bytes[i];
        if matches!(b, 0xC2 | 0xD8 | 0xE2) {
          if let Some((ctrl, width)) = match_utf8_control(bytes, i, false) {
            if start < i {
              writer.write_all(&bytes[start..i])?;
            }
            match ctrl {
              Utf8Control::C1(lo) => {
                writer.write_all(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(lo >> 4) as usize], HEX_LOWER[(lo & 0x0F) as usize]])?;
              }
              Utf8Control::Bidi(cp) | Utf8Control::LineSep(cp) => {
                writer.write_all(b"\\")?;
                writer.write_all(&encode_u_brace(cp))?;
              }
            }
            i += width;
            start = i;
            continue;
          }
          i += if b == 0xE2 { 3 } else { 2 };
        } else {
          i += 1;
        }
      }
      if start < bytes.len() {
        writer.write_all(&bytes[start..])?;
      }
      Ok(())
    }
  }

  #[inline]
  fn is_clean_json_ascii(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
      if super::swar_has_pretty_escape(u64::from_ne_bytes(*chunk)) {
        return false;
      }
    }
    for &b in rem {
      if b < 0x20 || b == b'"' || b == b'\\' || b >= 0x7F {
        return false;
      }
    }
    true
  }

  #[inline]
  fn write_json_str(out: &mut Vec<u8>, s: &str) -> Result<(), String> {
    let bytes = s.as_bytes();
    if is_clean_json_ascii(bytes) {
      out.push(b'"');
      out.extend_from_slice(bytes);
      out.push(b'"');
      return Ok(());
    }
    let mut ser = serde_json::Serializer::with_formatter(&mut *out, SanitizingJsonFormatter);
    ser.serialize_str(s).map_err(|e| e.to_string())
  }

  #[inline]
  fn write_json_val(out: &mut Vec<u8>, v: &LogValue) -> Result<(), String> {
    match v {
      LogValue::String(s) => write_json_str(out, s),
      LogValue::Int(n) => {
        push_i64(out, *n);
        Ok(())
      }
      LogValue::Uint(n) => {
        push_u64(out, *n);
        Ok(())
      }
      LogValue::Float(f) => {
        if !f.is_finite() {
          return Err("cannot serialize non-finite float to JSON".into());
        }
        let mut ser = serde_json::Serializer::with_formatter(&mut *out, SanitizingJsonFormatter);
        ser.serialize_f64(*f).map_err(|e| e.to_string())
      }
      LogValue::Bool(b) => {
        out.extend_from_slice(if *b { b"true" } else { b"false" });
        Ok(())
      }
      LogValue::Null => {
        out.extend_from_slice(b"null");
        Ok(())
      }
    }
  }

  pub(super) fn write_json_record(out: &mut Vec<u8>, msg: &Message) -> Result<(), String> {
    out.reserve(128 + msg.name.len() + msg.args.len() * 24 + msg.bindings.len_hint() * 32);
    let res = (|| -> Result<(), String> {
      out.extend_from_slice(b"{\"sn\":");
      push_u64(out, msg.sn);
      out.extend_from_slice(b",\"ts\":");
      push_u64(out, msg.ts);
      out.extend_from_slice(b",\"name\":");
      write_json_str(out, &msg.name)?;
      out.extend_from_slice(b",\"type\":\"");
      out.extend_from_slice(msg.kind.as_str().as_bytes());
      out.extend_from_slice(b"\",\"level\":");
      push_u64(out, u64::from(msg.level));
      out.extend_from_slice(b",\"args\":[");
      for (i, v) in msg.args.iter().enumerate() {
        if i > 0 {
          out.push(b',');
        }
        write_json_val(out, v)?;
      }
      out.extend_from_slice(b"],\"bindings\":{");
      let mut first = true;
      msg.bindings.try_for_each_entry(|k, v| {
        if !first {
          out.push(b',');
        }
        first = false;
        write_json_str(out, k)?;
        out.push(b':');
        write_json_val(out, v)
      })?;
      out.extend_from_slice(b"}}\n");
      Ok(())
    })();
    if res.is_err() {
      out.clear();
    }
    res
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FormatOptions {
  pub format: OutputFormat,
  pub timestamps: bool,
  pub ansi: bool,
}
impl FormatOptions {
  pub const fn from_config(cfg: &ExporterConfig) -> Self {
    Self { format: cfg.format, timestamps: cfg.timestamps, ansi: cfg.ansi }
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
  last_sec_start: u64,
  last_sec_end: u64,
  last_hms: [u8; 8],
}
impl Default for EncodeScratch {
  fn default() -> Self {
    Self::new(0)
  }
}
impl EncodeScratch {
  pub fn new(cap: usize) -> Self {
    Self { buf: Vec::with_capacity(cap), last_sec_start: 0, last_sec_end: 0, last_hms: *b"00:00:00" }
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
    static ENCODE_SCRATCH: RefCell<EncodeScratch> = const { RefCell::new(EncodeScratch { buf: Vec::new(), last_sec_start: 0, last_sec_end: 0, last_hms: *b"00:00:00" }) };
  }
  ENCODE_SCRATCH.with(|cell| {
    if let Ok(mut scratch) = cell.try_borrow_mut() {
      encode_record_into(opts, msg, &mut scratch)?;
      let res = f(&scratch.buf);
      scratch.maybe_shrink(CALLER_BUF_MAX_RETAIN);
      res
    } else {
      let mut scratch = EncodeScratch::new(256);
      encode_record_into(opts, msg, &mut scratch)?;
      f(&scratch.buf)
    }
  })
}

pub(crate) fn encode_record_append(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  match opts.format {
    OutputFormat::Pretty => {
      write_pretty(scratch, msg, opts.timestamps, opts.ansi);
      scratch.buf.push(b'\n');
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      let base = scratch.buf.len();
      if let Err(e) = json_ser::write_json_record(&mut scratch.buf, msg) {
        scratch.buf.truncate(base);
        return Err(e);
      }
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => return Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => {
      let base = scratch.buf.len();
      scratch.buf.extend_from_slice(&[0u8; 4]);
      scratch.buf = postcard::to_extend(msg, std::mem::take(&mut scratch.buf)).map_err(|e| e.to_string())?;
      let Ok(len) = u32::try_from(scratch.buf.len() - base - 4) else {
        scratch.buf.truncate(base);
        return Err("postcard frame > u32".to_owned());
      };
      scratch.buf[base..base + 4].copy_from_slice(&len.to_be_bytes());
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
