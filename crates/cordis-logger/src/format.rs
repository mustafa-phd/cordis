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

#[cfg(feature = "json")]
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const DEC_PAIRS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
fn push_u64(buf: &mut Vec<u8>, mut v: u64) {
  if v < 10 {
    buf.push(b'0' + v as u8);
    return;
  }
  let mut tmp = [0u8; 20];
  let mut pos = 20usize;
  while v >= 100 {
    let rem = ((v % 100) as usize) * 2;
    v /= 100;
    pos -= 2;
    tmp[pos] = DEC_PAIRS[rem];
    tmp[pos + 1] = DEC_PAIRS[rem + 1];
  }
  if v >= 10 {
    let rem = (v as usize) * 2;
    pos -= 2;
    tmp[pos] = DEC_PAIRS[rem];
    tmp[pos + 1] = DEC_PAIRS[rem + 1];
  } else {
    pos -= 1;
    tmp[pos] = b'0' + v as u8;
  }
  buf.extend_from_slice(&tmp[pos..]);
}

#[inline]
fn push_i64(buf: &mut Vec<u8>, v: i64) {
  if v < 0 {
    buf.push(b'-');
    push_u64(buf, v.unsigned_abs());
  } else {
    push_u64(buf, v as u64);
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

const PRETTY_QUOTE_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    if i <= 0x20 || i == b'=' as usize || i == b'"' as usize || i == b'\\' as usize || i >= 0x7f {
      t[i] = 1;
    }
    i += 1;
  }
  t
};

const PRETTY_ESCAPE_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 256 {
    if (i < 0x20 && i != b'\t' as usize) || i == b'"' as usize || i == b'\\' as usize || i >= 0x7f {
      t[i] = 1;
    }
    i += 1;
  }
  t
};

fn push_escaped_char(buf: &mut Vec<u8>, ch: char) {
  match ch {
    '"' => buf.extend_from_slice(b"\\\""),
    '\\' => buf.extend_from_slice(b"\\\\"),
    '\n' => buf.extend_from_slice(b"\\n"),
    '\r' => buf.extend_from_slice(b"\\r"),
    '\x1b' => buf.extend_from_slice(b"\\x1b"),
    c => {
      let _ = write!(Utf8Buf(buf), "\\u{{{:04x}}}", c as u32);
    }
  }
}

fn push_sanitized(buf: &mut Vec<u8>, input: &str) {
  let bytes = input.as_bytes();
  if bytes.is_empty() {
    buf.extend_from_slice(b"\"\"");
    return;
  }
  let mut i = 0usize;
  let mut first_quote = None;
  while i < bytes.len() {
    let b = bytes[i];
    if PRETTY_QUOTE_LUT[b as usize] != 0 {
      if b < 0x80 {
        first_quote = Some(i);
        break;
      }
      if let Some(ch) = input[i..].chars().next() {
        if is_pretty_quote_trigger(ch) {
          first_quote = Some(i);
          break;
        }
        i += ch.len_utf8();
        continue;
      }
    }
    i += 1;
  }
  let Some(first) = first_quote else {
    buf.extend_from_slice(bytes);
    return;
  };
  buf.push(b'"');
  buf.extend_from_slice(&bytes[..first]);
  let mut start = first;
  let mut pos = first;
  while pos < bytes.len() {
    let b = bytes[pos];
    if PRETTY_ESCAPE_LUT[b as usize] == 0 {
      pos += 1;
      continue;
    }
    if b < 0x80 {
      if start < pos {
        buf.extend_from_slice(&bytes[start..pos]);
      }
      push_escaped_char(buf, b as char);
      pos += 1;
      start = pos;
    } else if let Some(ch) = input[pos..].chars().next() {
      let clen = ch.len_utf8();
      if is_pretty_unsafe_char(ch) {
        if start < pos {
          buf.extend_from_slice(&bytes[start..pos]);
        }
        push_escaped_char(buf, ch);
        start = pos + clen;
      }
      pos += clen;
    } else {
      pos += 1;
    }
  }
  if start < bytes.len() {
    buf.extend_from_slice(&bytes[start..]);
  }
  buf.push(b'"');
}

fn write_val(buf: &mut Vec<u8>, v: &LogValue) {
  match v {
    LogValue::String(s) => push_sanitized(buf, s),
    LogValue::Int(n) => push_i64(buf, *n),
    LogValue::Uint(n) => push_u64(buf, *n),
    LogValue::Bool(true) => buf.extend_from_slice(b"true"),
    LogValue::Bool(false) => buf.extend_from_slice(b"false"),
    LogValue::Null => buf.extend_from_slice(b"null"),
    LogValue::Float(f) => {
      let _ = write!(Utf8Buf(buf), "{f}");
    }
  }
}

#[inline]
fn write_pretty_timestamp(buf: &mut Vec<u8>, ts: u64, ansi: bool) {
  let day_ms = (ts % 86_400_000) as u32;
  let (secs, ms) = (day_ms / 1_000, day_ms % 1_000);
  let (h, m, s) = ((secs / 3_600) as usize, ((secs % 3_600) / 60) as usize, (secs % 60) as usize);
  let ms_hi = (ms / 100) as u8;
  let ms_lo = ((ms % 100) as usize) * 2;
  let ts_bytes =
    [DEC_PAIRS[h * 2], DEC_PAIRS[h * 2 + 1], b':', DEC_PAIRS[m * 2], DEC_PAIRS[m * 2 + 1], b':', DEC_PAIRS[s * 2], DEC_PAIRS[s * 2 + 1], b'.', b'0' + ms_hi, DEC_PAIRS[ms_lo], DEC_PAIRS[ms_lo + 1]];
  if ansi {
    buf.extend_from_slice(b"\x1b[2m");
    buf.extend_from_slice(&ts_bytes);
    buf.extend_from_slice(b"\x1b[0m ");
  } else {
    buf.extend_from_slice(&ts_bytes);
    buf.push(b' ');
  }
}

fn write_pretty(buf: &mut Vec<u8>, msg: &Message, timestamps: bool, ansi: bool) {
  if timestamps {
    write_pretty_timestamp(buf, msg.ts, ansi);
  }
  buf.extend_from_slice(msg.kind.pretty_badge(ansi).as_bytes());
  push_sanitized(buf, &msg.name);
  buf.push(b' ');
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      buf.push(b' ');
    }
    write_val(buf, arg);
  }
  msg.bindings.for_each(|k, v| {
    buf.push(b' ');
    push_sanitized(buf, k);
    buf.push(b'=');
    write_val(buf, v);
  });
}

#[cfg(feature = "json")]
const JSON_STR_LUT: [u8; 256] = {
  let mut t = [0u8; 256];
  let mut i = 0usize;
  while i < 0x20 {
    t[i] = 1;
    i += 1;
  }
  t[b'"' as usize] = 1;
  t[b'\\' as usize] = 1;
  t[0xC2] = 2; // U+0080..=U+009F (C1 controls)
  t[0xD8] = 2; // U+061C (Arabic Letter Mark)
  t[0xE2] = 2; // U+200E..=U+200F, U+202A..=U+202E, U+2066..=U+2069 (bidi)
  t
};

#[cfg(feature = "json")]
fn push_json_str(buf: &mut Vec<u8>, s: &str) {
  let bytes = s.as_bytes();
  buf.push(b'"');
  let mut start = 0usize;
  let mut i = 0usize;
  while i < bytes.len() {
    let b = bytes[i];
    let cls = JSON_STR_LUT[b as usize];
    if cls == 0 {
      i += 1;
      continue;
    }
    if cls == 1 {
      if start < i {
        buf.extend_from_slice(&bytes[start..i]);
      }
      match b {
        b'"' => buf.extend_from_slice(b"\\\""),
        b'\\' => buf.extend_from_slice(b"\\\\"),
        0x08 => buf.extend_from_slice(b"\\b"),
        0x0C => buf.extend_from_slice(b"\\f"),
        b'\n' => buf.extend_from_slice(b"\\n"),
        b'\r' => buf.extend_from_slice(b"\\r"),
        b'\t' => buf.extend_from_slice(b"\\t"),
        c => buf.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(c >> 4) as usize], HEX_LOWER[(c & 0xf) as usize]]),
      }
      i += 1;
      start = i;
      continue;
    }
    // cls == 2: check exact UTF-8 sequences for C1 controls and bidi chars.
    if b == 0xC2 && i + 1 < bytes.len() && (0x80..=0x9F).contains(&bytes[i + 1]) {
      let c = bytes[i + 1];
      if start < i {
        buf.extend_from_slice(&bytes[start..i]);
      }
      buf.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(c >> 4) as usize], HEX_LOWER[(c & 0xf) as usize]]);
      i += 2;
      start = i;
      continue;
    }
    if b == 0xD8 && i + 1 < bytes.len() && bytes[i + 1] == 0x9C {
      if start < i {
        buf.extend_from_slice(&bytes[start..i]);
      }
      buf.extend_from_slice(b"\\\\u{061c}");
      i += 2;
      start = i;
      continue;
    }
    if b == 0xE2 && i + 2 < bytes.len() {
      let (b1, b2) = (bytes[i + 1], bytes[i + 2]);
      let cp: Option<u32> = if b1 == 0x80 && (matches!(b2, 0x8E..=0x8F) || matches!(b2, 0xAA..=0xAE)) {
        Some(0x2000 | (u32::from(b2) & 0x3F))
      } else if b1 == 0x81 && matches!(b2, 0xA6..=0xA9) {
        Some(0x2040 | (u32::from(b2) & 0x3F))
      } else {
        None
      };
      if let Some(cp) = cp {
        if start < i {
          buf.extend_from_slice(&bytes[start..i]);
        }
        buf.extend_from_slice(&[
          b'\\',
          b'\\',
          b'u',
          b'{',
          HEX_LOWER[((cp >> 12) & 0xf) as usize],
          HEX_LOWER[((cp >> 8) & 0xf) as usize],
          HEX_LOWER[((cp >> 4) & 0xf) as usize],
          HEX_LOWER[(cp & 0xf) as usize],
          b'}',
        ]);
        i += 3;
        start = i;
        continue;
      }
    }
    i += 1;
  }
  if start < bytes.len() {
    buf.extend_from_slice(&bytes[start..]);
  }
  buf.push(b'"');
}

#[cfg(feature = "json")]
fn push_json_val(buf: &mut Vec<u8>, v: &LogValue) -> Result<(), String> {
  match v {
    LogValue::String(s) => push_json_str(buf, s),
    LogValue::Int(n) => push_i64(buf, *n),
    LogValue::Uint(n) => push_u64(buf, *n),
    LogValue::Float(f) => {
      if !f.is_finite() {
        return Err("cannot serialize non-finite float to JSON".into());
      }
      serde_json::to_writer(&mut *buf, f).map_err(|e| e.to_string())?;
    }
    LogValue::Bool(true) => buf.extend_from_slice(b"true"),
    LogValue::Bool(false) => buf.extend_from_slice(b"false"),
    LogValue::Null => buf.extend_from_slice(b"null"),
  }
  Ok(())
}

#[cfg(feature = "json")]
fn write_json(buf: &mut Vec<u8>, msg: &Message) -> Result<(), String> {
  buf.extend_from_slice(b"{\"sn\":");
  push_u64(buf, msg.sn);
  buf.extend_from_slice(b",\"ts\":");
  push_u64(buf, msg.ts);
  buf.extend_from_slice(b",\"name\":");
  push_json_str(buf, &msg.name);
  buf.extend_from_slice(b",\"type\":\"");
  buf.extend_from_slice(msg.kind.as_json_str().as_bytes());
  buf.extend_from_slice(b"\",\"level\":");
  push_u64(buf, u64::from(msg.level));
  buf.extend_from_slice(b",\"args\":[");
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      buf.push(b',');
    }
    push_json_val(buf, arg)?;
  }
  buf.extend_from_slice(b"],\"bindings\":{");
  let mut first = true;
  let mut err: Option<String> = None;
  msg.bindings.for_each(|k, v| {
    if err.is_some() {
      return;
    }
    if !first {
      buf.push(b',');
    }
    first = false;
    push_json_str(buf, k);
    buf.push(b':');
    if let Err(e) = push_json_val(buf, v) {
      err = Some(e);
    }
  });
  if let Some(e) = err {
    return Err(e);
  }
  buf.extend_from_slice(b"}}\n");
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
      if let Err(e) = write_json(&mut scratch.buf, msg) {
        scratch.buf.clear();
        return Err(e);
      }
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
