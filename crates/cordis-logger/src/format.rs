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

const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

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

#[cfg(feature = "json")]
#[inline]
fn push_u8(buf: &mut Vec<u8>, n: u8) {
  if n < 10 {
    buf.push(b'0' + n);
  } else if n < 100 {
    let d = (n as usize) * 2;
    buf.extend_from_slice(&[DEC_DIGITS_LUT[d], DEC_DIGITS_LUT[d + 1]]);
  } else {
    let d = ((n % 100) as usize) * 2;
    buf.extend_from_slice(&[b'0' + (n / 100), DEC_DIGITS_LUT[d], DEC_DIGITS_LUT[d + 1]]);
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

fn write_escaped_char(out: &mut Vec<u8>, ch: char) {
  match ch {
    '"' => out.extend_from_slice(b"\\\""),
    '\\' => out.extend_from_slice(b"\\\\"),
    '\n' => out.extend_from_slice(b"\\n"),
    '\r' => out.extend_from_slice(b"\\r"),
    '\x1b' => out.extend_from_slice(b"\\x1b"),
    c => {
      let _ = write!(Utf8Buf(out), "\\u{{{:04x}}}", c as u32);
    }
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

fn push_sanitized(out: &mut Vec<u8>, input: &str) {
  if input.is_empty() {
    out.extend_from_slice(b"\"\"");
    return;
  }
  let bytes = input.as_bytes();
  let mut idx = 0;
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
      write_escaped_char(out, b as char);
      i += 1;
      start = i;
      continue;
    }
    match b {
      0xC2 if i + 1 < bytes.len() && bytes[i + 1] <= 0x9F => {
        if start < i {
          out.extend_from_slice(&bytes[start..i]);
        }
        write_escaped_char(out, char::from(bytes[i + 1]));
        i += 2;
        start = i;
      }
      0xD8 if i + 1 < bytes.len() && bytes[i + 1] == 0x9C => {
        if start < i {
          out.extend_from_slice(&bytes[start..i]);
        }
        out.extend_from_slice(b"\\u{061c}");
        i += 2;
        start = i;
      }
      0xE2 if i + 2 < bytes.len() => {
        let b1 = bytes[i + 1];
        let b2 = bytes[i + 2];
        if (b1 == 0x80 && matches!(b2, 0x8E..=0x8F | 0xA8..=0xAE)) || (b1 == 0x81 && matches!(b2, 0xA6..=0xA9)) {
          if start < i {
            out.extend_from_slice(&bytes[start..i]);
          }
          let lo = if b1 == 0x80 { b2 & 0x3F } else { 0x40 | (b2 & 0x3F) };
          out.extend_from_slice(&[b'\\', b'u', b'{', b'2', b'0', HEX_LOWER[(lo >> 4) as usize], HEX_LOWER[(lo & 0x0F) as usize], b'}']);
          i += 3;
          start = i;
        } else {
          i += 3;
        }
      }
      _ => i += 1,
    }
  }
  if start < bytes.len() {
    out.extend_from_slice(&bytes[start..]);
  }
  out.push(b'"');
}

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

fn write_pretty(out: &mut Vec<u8>, msg: &Message, timestamps: bool, ansi: bool) {
  if timestamps {
    let day_ms = (msg.ts % 86_400_000) as u32;
    let (secs, ms) = (day_ms / 1_000, day_ms % 1_000);
    let (h, m, s) = ((secs / 3_600) as usize, ((secs % 3_600) / 60) as usize, (secs % 60) as usize);
    let ms_hi = (ms / 100) as u8;
    let ms_lo = ((ms % 100) as usize) * 2;
    let ts_bytes = [
      DEC_DIGITS_LUT[h * 2],
      DEC_DIGITS_LUT[h * 2 + 1],
      b':',
      DEC_DIGITS_LUT[m * 2],
      DEC_DIGITS_LUT[m * 2 + 1],
      b':',
      DEC_DIGITS_LUT[s * 2],
      DEC_DIGITS_LUT[s * 2 + 1],
      b'.',
      b'0' + ms_hi,
      DEC_DIGITS_LUT[ms_lo],
      DEC_DIGITS_LUT[ms_lo + 1],
    ];
    if ansi {
      out.extend_from_slice(b"\x1b[2m");
      out.extend_from_slice(&ts_bytes);
      out.extend_from_slice(b"\x1b[0m ");
    } else {
      out.extend_from_slice(&ts_bytes);
      out.push(b' ');
    }
  }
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
const JSON_SCAN: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 0x20 {
    t[i] = 1;
    i += 1;
  }
  t[b'"' as usize] = 1;
  t[b'\\' as usize] = 1;
  // UTF-8 lead bytes that can begin C1 (U+0080..=U+009F) or bidi (U+061C, U+200E..=200F, U+202A..=202E, U+2066..=2069).
  // These bytes never appear as UTF-8 continuation bytes (0x80..=0xBF).
  t[0xC2] = 2;
  t[0xD8] = 2;
  t[0xE2] = 2;
  t
};

#[cfg(feature = "json")]
#[inline]
fn push_json_str(out: &mut Vec<u8>, s: &str) {
  let bytes = s.as_bytes();
  out.reserve(bytes.len() + 2);
  out.push(b'"');
  let mut start = 0usize;
  let mut i = 0usize;
  while i < bytes.len() {
    let b = bytes[i];
    let cls = JSON_SCAN[b as usize];
    if cls == 0 {
      i += 1;
      continue;
    }
    if cls == 1 {
      if start < i {
        out.extend_from_slice(&bytes[start..i]);
      }
      match b {
        b'"' => out.extend_from_slice(b"\\\""),
        b'\\' => out.extend_from_slice(b"\\\\"),
        0x08 => out.extend_from_slice(b"\\b"),
        0x09 => out.extend_from_slice(b"\\t"),
        0x0A => out.extend_from_slice(b"\\n"),
        0x0C => out.extend_from_slice(b"\\f"),
        0x0D => out.extend_from_slice(b"\\r"),
        c => out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(c >> 4) as usize], HEX_LOWER[(c & 0x0F) as usize]]),
      }
      i += 1;
      start = i;
      continue;
    }
    // cls == 2: lead byte 0xC2, 0xD8, or 0xE2.
    match b {
      0xC2 if i + 1 < bytes.len() && bytes[i + 1] <= 0x9F => {
        if start < i {
          out.extend_from_slice(&bytes[start..i]);
        }
        let lo = bytes[i + 1];
        out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(lo >> 4) as usize], HEX_LOWER[(lo & 0x0F) as usize]]);
        i += 2;
        start = i;
      }
      0xD8 if i + 1 < bytes.len() && bytes[i + 1] == 0x9C => {
        if start < i {
          out.extend_from_slice(&bytes[start..i]);
        }
        out.extend_from_slice(b"\\\\u{061c}");
        i += 2;
        start = i;
      }
      0xE2 if i + 2 < bytes.len() => {
        let b1 = bytes[i + 1];
        let b2 = bytes[i + 2];
        if (b1 == 0x80 && matches!(b2, 0x8E..=0x8F | 0xAA..=0xAE)) || (b1 == 0x81 && matches!(b2, 0xA6..=0xA9)) {
          if start < i {
            out.extend_from_slice(&bytes[start..i]);
          }
          let lo = if b1 == 0x80 { b2 & 0x3F } else { 0x40 | (b2 & 0x3F) };
          out.extend_from_slice(&[b'\\', b'\\', b'u', b'{', b'2', b'0', HEX_LOWER[(lo >> 4) as usize], HEX_LOWER[(lo & 0x0F) as usize], b'}']);
          i += 3;
          start = i;
        } else {
          i += 3;
        }
      }
      _ => i += 1,
    }
  }
  if start < bytes.len() {
    out.extend_from_slice(&bytes[start..]);
  }
  out.push(b'"');
}

#[cfg(feature = "json")]
#[inline]
fn push_json_val(out: &mut Vec<u8>, v: &LogValue) -> Result<(), String> {
  match v {
    LogValue::String(s) => push_json_str(out, s),
    LogValue::Int(n) => push_i64(out, *n),
    LogValue::Uint(n) => push_u64(out, *n),
    LogValue::Float(f) => serde_json::to_writer(&mut *out, f).map_err(|e| e.to_string())?,
    LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    LogValue::Null => out.extend_from_slice(b"null"),
  }
  Ok(())
}

#[cfg(feature = "json")]
fn write_json_record(out: &mut Vec<u8>, msg: &Message) -> Result<(), String> {
  out.extend_from_slice(b"{\"sn\":");
  push_u64(out, msg.sn);
  out.extend_from_slice(b",\"ts\":");
  push_u64(out, msg.ts);
  out.extend_from_slice(b",\"name\":");
  push_json_str(out, &msg.name);
  out.extend_from_slice(b",\"type\":\"");
  out.extend_from_slice(msg.kind.as_str().as_bytes());
  out.extend_from_slice(b"\",\"level\":");
  push_u8(out, msg.level);
  out.extend_from_slice(b",\"args\":[");
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      out.push(b',');
    }
    push_json_val(out, arg)?;
  }
  out.extend_from_slice(b"],\"bindings\":{");
  let mut first = true;
  let mut err: Option<String> = None;
  msg.bindings.for_each_entry(|k, v| {
    if err.is_some() {
      return;
    }
    if !first {
      out.push(b',');
    }
    first = false;
    push_json_str(out, k);
    out.push(b':');
    if let Err(e) = push_json_val(out, v) {
      err = Some(e);
    }
  });
  if let Some(e) = err {
    out.clear();
    return Err(e);
  }
  out.extend_from_slice(b"}}\n");
  Ok(())
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FormatOptions {
  pub(crate) format: OutputFormat,
  pub(crate) timestamps: bool,
  pub(crate) ansi: bool,
}
impl FormatOptions {
  pub(crate) const fn from_config(cfg: &ExporterConfig) -> Self {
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

pub(crate) struct EncodeScratch {
  pub(crate) buf: Vec<u8>,
}
impl EncodeScratch {
  pub(crate) fn new(cap: usize) -> Self {
    Self { buf: Vec::with_capacity(cap) }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn maybe_shrink(&mut self, max_retain: usize) {
    if self.buf.capacity() > max_retain {
      self.buf.clear();
      self.buf.shrink_to(4096);
    }
  }
}

pub(crate) fn validate_record_format(format: OutputFormat, msg: &Message) -> Result<(), String> {
  match format {
    OutputFormat::Pretty | OutputFormat::Postcard => Ok(()),
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      if msg.args.iter().any(|v| matches!(v, LogValue::Float(f) if !f.is_finite())) || msg.bindings.has_non_finite_float() {
        return Err("cannot serialize non-finite float to JSON".into());
      }
      Ok(())
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => {
      let _ = msg;
      Err("json output format requires the `json` feature".into())
    }
  }
}

pub(crate) fn encode_validated_record_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  scratch.buf.clear();
  match opts.format {
    OutputFormat::Pretty => {
      write_pretty(&mut scratch.buf, msg, opts.timestamps, opts.ansi);
      scratch.buf.push(b'\n');
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      write_json_record(&mut scratch.buf, msg)?;
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => return Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => {
      scratch.buf.extend_from_slice(&[0u8; 4]);
      scratch.buf = postcard::to_extend(msg, std::mem::take(&mut scratch.buf)).map_err(|e| e.to_string())?;
      let len = u32::try_from(scratch.buf.len() - 4).map_err(|_| "postcard frame > u32".to_owned())?;
      scratch.buf[..4].copy_from_slice(&len.to_be_bytes());
    }
  }
  Ok(())
}
