use cordis_integrity::ascii::{DEC_DIGITS_LUT, fmt_i64, fmt_u64};
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, encode_hex_lower};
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

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

// Bit 0 (1): pretty quote-only (' ', '='); Bit 1 (2): ASCII escape (<0x20, '"', '\\', 0x7F); Bit 2 (4): UTF-8 control lead (0xC2, 0xD8, 0xE2); Bit 3 (8): other non-ASCII.
const CHAR_CLASS: [u8; 256] = {
  let (mut t, mut i) = ([0u8; 256], 0);
  while i < 256 {
    t[i] = if i < 0x20 || matches!(i as u8, b'"' | b'\\' | 0x7F) {
      2
    } else if matches!(i as u8, b' ' | b'=') {
      1
    } else if matches!(i as u8, 0xC2 | 0xD8 | 0xE2) {
      4 | 8
    } else if i >= 0x80 {
      8
    } else {
      0
    };
    i += 1;
  }
  t
};

#[inline]
const fn swar_has_byte(w: u64, b: u8) -> u64 {
  let x = w ^ (b as u64 * SWAR_LO);
  x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}
#[inline]
const fn swar_escape_mask(w: u64) -> u64 {
  (w | w.wrapping_sub(0x20 * SWAR_LO) | w.wrapping_add(SWAR_LO) | swar_has_byte(w, b'"') | swar_has_byte(w, b'\\')) & SWAR_HI
}
#[inline]
fn swar_skip_clean(bytes: &[u8], i: &mut usize) {
  for chunk in bytes[*i..].as_chunks::<8>().0 {
    let m = swar_escape_mask(u64::from_le_bytes(*chunk));
    if m != 0 {
      *i += (m.trailing_zeros() >> 3) as usize;
      return;
    }
    *i += 8;
  }
}

#[inline]
pub(crate) fn format_ymd(days: i64) -> Option<[u8; 10]> {
  let (y, m, d) = cordis_core::civil_from_days(days);
  if !(0..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
    return None;
  }
  let (yh, yl, mi, di) = (((y / 100) as usize) * 2, ((y % 100) as usize) * 2, (m as usize) * 2, (d as usize) * 2);
  let l = &DEC_DIGITS_LUT;
  Some([l[yh], l[yh + 1], l[yl], l[yl + 1], b'-', l[mi], l[mi + 1], b'-', l[di], l[di + 1]])
}

#[inline]
fn push_u64(buf: &mut Vec<u8>, n: u64) {
  if n < 10 {
    buf.push(b'0' + n as u8);
  } else if n < 100 {
    let i = (n as usize) * 2;
    buf.extend_from_slice(&DEC_DIGITS_LUT[i..i + 2]);
  } else if n < 10_000 {
    let (hi, lo) = ((n / 100) as usize, ((n % 100) as usize) * 2);
    if hi < 10 {
      buf.extend_from_slice(&[b'0' + hi as u8, DEC_DIGITS_LUT[lo], DEC_DIGITS_LUT[lo + 1]]);
    } else {
      buf.extend_from_slice(&[DEC_DIGITS_LUT[hi * 2], DEC_DIGITS_LUT[hi * 2 + 1], DEC_DIGITS_LUT[lo], DEC_DIGITS_LUT[lo + 1]]);
    }
  } else {
    buf.extend_from_slice(fmt_u64(n, &mut [0u8; 20]));
  }
}
#[inline]
fn push_i64(buf: &mut Vec<u8>, n: i64) {
  if n >= 0 { push_u64(buf, n as u64) } else { buf.extend_from_slice(fmt_i64(n, &mut [0u8; 21])) }
}
#[cold]
fn depth_exceeded_err() -> String {
  format!("log value nesting depth exceeds maximum of {DEFAULT_MAX_POSTCARD_DEPTH}")
}
#[inline]
fn encode_u_brace(c: u16) -> [u8; 8] {
  [b'\\', b'u', b'{', HEX_LOWER[((c >> 12) & 0xF) as usize], HEX_LOWER[((c >> 8) & 0xF) as usize], HEX_LOWER[((c >> 4) & 0xF) as usize], HEX_LOWER[(c & 0xF) as usize], b'}']
}

#[inline]
const fn utf8_char_width(b: u8) -> usize {
  if b >= 0xF0 {
    4
  } else if b >= 0xE0 {
    3
  } else if b >= 0xC0 {
    2
  } else {
    1
  }
}
#[inline]
const fn classify_control_cp(cp: u32, line_sep: bool) -> Option<u16> {
  match cp {
    0x0080..=0x009F | 0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => Some(cp as u16),
    0x2028..=0x2029 if line_sep => Some(cp as u16),
    _ => None,
  }
}
#[inline]
fn match_utf8_control(bytes: &[u8], i: usize, line_sep: bool) -> Option<(u16, usize)> {
  let (cp, width) = match bytes[i] {
    0xC2 if i + 1 < bytes.len() => (u32::from(bytes[i + 1]), 2),
    0xD8 if i + 1 < bytes.len() => (0x0600 | u32::from(bytes[i + 1] & 0x3F), 2),
    0xE2 if i + 2 < bytes.len() => (0x2000 | (u32::from(bytes[i + 1] & 0x3F) << 6) | u32::from(bytes[i + 2] & 0x3F), 3),
    _ => return None,
  };
  classify_control_cp(cp, line_sep).map(|c| (c, width))
}
fn is_pretty_quote_trigger(c: char) -> bool {
  c.is_whitespace() || matches!(c, '=' | '"' | '\\') || (c.is_control() && c != '\t') || classify_control_cp(c as u32, true).is_some()
}

#[inline]
fn push_sanitized(out: &mut Vec<u8>, input: &str) {
  if input.is_empty() {
    out.extend_from_slice(b"\"\"");
    return;
  }
  let bytes = input.as_bytes();
  let (mut idx, mut quote) = (0usize, false);
  let (chunks, rem) = bytes.as_chunks::<8>();
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let m = swar_escape_mask(w);
    if m != 0 {
      return push_sanitized_slow(out, input, bytes, idx + (m.trailing_zeros() >> 3) as usize, quote);
    }
    quote |= (swar_has_byte(w, b' ') | swar_has_byte(w, b'=')) != 0;
    idx += 8;
  }
  let flags = rem.iter().fold(0u8, |acc, &b| acc | CHAR_CLASS[b as usize]);
  if (flags & (2 | 8)) != 0 {
    let rel = rem.iter().position(|&b| (CHAR_CLASS[b as usize] & (2 | 8)) != 0).unwrap_or(0);
    return push_sanitized_slow(out, input, bytes, idx + rel, quote || (flags & 1) != 0);
  }
  if quote || (flags & 1) != 0 {
    out.push(b'"');
    out.extend_from_slice(bytes);
    out.push(b'"');
  } else {
    out.extend_from_slice(bytes);
  }
}

#[inline(never)]
fn push_sanitized_slow(out: &mut Vec<u8>, input: &str, bytes: &[u8], hit: usize, already_quoted: bool) {
  let first = if already_quoted || bytes[hit] < 0x80 || match_utf8_control(bytes, hit, true).is_some() {
    hit
  } else if let Some(rel) = input[hit..].find(is_pretty_quote_trigger) {
    hit + rel
  } else {
    return out.extend_from_slice(bytes);
  };
  out.push(b'"');
  let (mut start, mut i) = (0usize, first);
  while i < bytes.len() {
    swar_skip_clean(bytes, &mut i);
    if i >= bytes.len() {
      break;
    }
    let b = bytes[i];
    let cls = CHAR_CLASS[b as usize];
    if (cls & 2) != 0 && b != b'\t' {
      out.extend_from_slice(&bytes[start..i]);
      match b {
        b'"' => out.extend_from_slice(b"\\\""),
        b'\\' => out.extend_from_slice(b"\\\\"),
        b'\n' => out.extend_from_slice(b"\\n"),
        b'\r' => out.extend_from_slice(b"\\r"),
        0x1B => out.extend_from_slice(b"\\x1b"),
        c => out.extend_from_slice(&encode_u_brace(u16::from(c))),
      }
      i += 1;
      start = i;
    } else if (cls & 4) != 0 {
      if let Some((cp, width)) = match_utf8_control(bytes, i, true) {
        out.extend_from_slice(&bytes[start..i]);
        out.extend_from_slice(&encode_u_brace(cp));
        i += width;
        start = i;
      } else {
        i += if b == 0xE2 { 3 } else { 2 };
      }
    } else {
      i += utf8_char_width(b);
    }
  }
  out.extend_from_slice(&bytes[start..]);
  out.push(b'"');
}

#[cold]
#[inline(never)]
fn write_val_pretty_nested(out: &mut Vec<u8>, v: &LogValue, depth: usize) -> Result<(), ()> {
  if depth > DEFAULT_MAX_POSTCARD_DEPTH {
    return Err(());
  }
  match v {
    LogValue::Array(items) => {
      out.push(b'[');
      for (i, item) in items.iter().enumerate() {
        if i > 0 {
          out.extend_from_slice(b", ");
        }
        match item {
          LogValue::Array(_) | LogValue::Object(_) => write_val_pretty_nested(out, item, depth + 1)?,
          _ => write_val_pretty(out, item)?,
        }
      }
      out.push(b']');
    }
    LogValue::Object(map) => {
      out.push(b'{');
      for (i, (k, val)) in map.iter().enumerate() {
        if i > 0 {
          out.extend_from_slice(b", ");
        }
        push_sanitized(out, k);
        out.push(b'=');
        match val {
          LogValue::Array(_) | LogValue::Object(_) => write_val_pretty_nested(out, val, depth + 1)?,
          _ => write_val_pretty(out, val)?,
        }
      }
      out.push(b'}');
    }
    _ => write_val_pretty(out, v)?,
  }
  Ok(())
}

#[inline(always)]
fn write_val_pretty(out: &mut Vec<u8>, v: &LogValue) -> Result<(), ()> {
  match v {
    LogValue::String(s) => push_sanitized(out, s),
    LogValue::Int(n) => push_i64(out, *n),
    LogValue::Uint(n) => push_u64(out, *n),
    LogValue::Float(f) => {
      #[cfg(feature = "json")]
      if f.is_finite() {
        let abs = f.abs();
        if f.fract() == 0.0 && abs < 9_007_199_254_740_992.0 {
          if *f == 0.0 && f.is_sign_negative() {
            out.extend_from_slice(b"-0")
          } else {
            push_i64(out, *f as i64)
          }
          return Ok(());
        }
        if (1e-4..1e15).contains(&abs) && serde::Serializer::serialize_f64(&mut serde_json::Serializer::new(&mut *out), *f).is_ok() {
          return Ok(());
        }
      }
      let _ = std::io::Write::write_fmt(out, format_args!("{f}"));
    }
    LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    LogValue::Null => out.extend_from_slice(b"null"),
    LogValue::Array(_) | LogValue::Object(_) => return write_val_pretty_nested(out, v, 1),
  }
  Ok(())
}

#[derive(Clone, Copy)]
enum TsKind {
  None,
  Iso,
  Time,
  Epoch(usize),
}

#[inline(never)]
fn write_pretty(scratch: &mut EncodeScratch, msg: &Message, timestamps: bool, timestamp_format: TimestampFormat, ansi: bool) -> Result<(), String> {
  let ts_kind = scratch.resolve_ts(timestamps, timestamp_format, msg.ts);
  let out = &mut scratch.buf;
  let base = out.len();
  match ts_kind {
    TsKind::None => {}
    TsKind::Iso if ansi => out.extend_from_slice(&scratch.last_iso_ansi),
    _ => {
      let slice = match ts_kind {
        TsKind::Iso => &scratch.last_iso_ansi[4..28],
        TsKind::Time => &scratch.last_iso_ansi[15..27],
        TsKind::Epoch(len) => &scratch.last_epoch_ts_buf[..len],
        TsKind::None => &[],
      };
      if ansi {
        out.extend_from_slice(b"\x1b[2m");
      }
      out.extend_from_slice(slice);
      out.extend_from_slice(if ansi { b"\x1b[0m " } else { b" " });
    }
  }
  out.extend_from_slice(msg.kind.pretty_badge(ansi).as_bytes());
  push_sanitized(out, &msg.name);
  out.push(b' ');
  let mut write_body = || -> Result<(), ()> {
    for (i, arg) in msg.args.iter().enumerate() {
      if i > 0 {
        out.push(b' ');
      }
      write_val_pretty(out, arg)?;
    }
    msg.bindings.try_for_each_entry(|k, v| {
      out.push(b' ');
      push_sanitized(out, k);
      out.push(b'=');
      write_val_pretty(out, v)
    })
  };
  if write_body().is_err() {
    out.truncate(base);
    return Err(depth_exceeded_err());
  }
  if let Some(ctx) = msg.valid_span_context() {
    if let Some(span_name) = msg.span_name.as_deref() {
      out.extend_from_slice(b" span_name=");
      push_sanitized(out, span_name);
    }
    out.extend_from_slice(b" trace_id=");
    out.extend_from_slice(encode_hex_lower(&ctx.trace_id()).as_bytes());
    out.extend_from_slice(b" span_id=");
    out.extend_from_slice(encode_hex_lower(&ctx.span_id()).as_bytes());
  }
  out.push(b'\n');
  Ok(())
}

#[cold]
#[inline(never)]
fn serialize_val_nested<const JSON: bool, S: serde::Serializer>(v: &LogValue, depth: usize, serializer: S) -> Result<S::Ok, S::Error> {
  use serde::ser::{Error as _, SerializeMap as _, SerializeSeq as _};
  struct Nested<'a, const JSON: bool>(&'a LogValue, usize);
  impl<const JSON: bool> Serialize for Nested<'_, JSON> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      match self.0 {
        LogValue::Array(_) | LogValue::Object(_) => serialize_val_nested::<JSON, _>(self.0, self.1, s),
        _ => SerVal::<JSON>(self.0).serialize(s),
      }
    }
  }
  struct Slice<'a, const JSON: bool>(&'a [LogValue], usize);
  impl<const JSON: bool> Serialize for Slice<'_, JSON> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      let mut seq = s.serialize_seq(Some(self.0.len()))?;
      for v in self.0 {
        seq.serialize_element(&Nested::<JSON>(v, self.1))?;
      }
      seq.end()
    }
  }
  struct Map<'a, const JSON: bool>(&'a std::collections::BTreeMap<String, LogValue>, usize);
  impl<const JSON: bool> Serialize for Map<'_, JSON> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      let mut map = s.serialize_map(Some(self.0.len()))?;
      for (k, v) in self.0 {
        map.serialize_entry(k, &Nested::<JSON>(v, self.1))?;
      }
      map.end()
    }
  }
  if depth >= DEFAULT_MAX_POSTCARD_DEPTH {
    return Err(S::Error::custom(if JSON { depth_exceeded_err() } else { "depth".into() }));
  }
  match v {
    LogValue::Array(items) if JSON => Slice::<true>(items, depth + 1).serialize(serializer),
    LogValue::Object(map) if JSON => Map::<true>(map, depth + 1).serialize(serializer),
    LogValue::Array(items) => (6u8, Slice::<false>(items, depth + 1)).serialize(serializer),
    LogValue::Object(map) => (7u8, Map::<false>(map, depth + 1)).serialize(serializer),
    _ => SerVal::<JSON>(v).serialize(serializer),
  }
}

struct SerVal<'a, const JSON: bool>(&'a LogValue);
impl<const JSON: bool> Serialize for SerVal<'_, JSON> {
  #[inline(always)]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::Error as _;
    match self.0 {
      LogValue::String(s) if JSON => serializer.serialize_str(s),
      LogValue::String(s) => (0u8, s.as_str()).serialize(serializer),
      LogValue::Int(n) if JSON => serializer.serialize_i64(*n),
      LogValue::Int(n) => (1u8, *n).serialize(serializer),
      LogValue::Uint(n) if JSON => serializer.serialize_u64(*n),
      LogValue::Uint(n) => (2u8, *n).serialize(serializer),
      LogValue::Float(f) if JSON => {
        if f.is_finite() {
          serializer.serialize_f64(*f)
        } else {
          Err(S::Error::custom("cannot serialize non-finite float to JSON"))
        }
      }
      LogValue::Float(f) => (3u8, *f).serialize(serializer),
      LogValue::Bool(b) if JSON => serializer.serialize_bool(*b),
      LogValue::Bool(b) => (4u8, *b).serialize(serializer),
      LogValue::Null if JSON => serializer.serialize_unit(),
      LogValue::Null => serializer.serialize_u8(5),
      LogValue::Array(_) | LogValue::Object(_) => serialize_val_nested::<JSON, _>(self.0, 0, serializer),
    }
  }
}

struct SerArgs<'a, const JSON: bool>(&'a [LogValue]);
impl<const JSON: bool> Serialize for SerArgs<'_, JSON> {
  #[inline(always)]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
    for v in self.0 {
      seq.serialize_element(&SerVal::<JSON>(v))?;
    }
    seq.end()
  }
}

struct SerBindings<'a, const JSON: bool>(&'a crate::message::Bindings);
impl<const JSON: bool> Serialize for SerBindings<'_, JSON> {
  #[inline(always)]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap as _;
    let mut map = serializer.serialize_map(if JSON { None } else { Some(self.0.len()) })?;
    self.0.try_for_each_entry(|k, v| map.serialize_entry(k, &SerVal::<JSON>(v)))?;
    map.end()
  }
}

#[cfg(feature = "json")]
mod json_codec {
  use std::io;

  use cordis_integrity::codec::encode_hex_lower;
  use serde::ser::SerializeStruct as _;
  use serde::{Serialize, Serializer};

  use super::{HEX_LOWER, SWAR_HI, SWAR_LO, SerArgs, SerBindings, TimestampFormat, encode_u_brace, match_utf8_control, utf8_char_width};
  use crate::message::Message;

  struct SanitizedJsonFormatter;
  impl serde_json::ser::Formatter for SanitizedJsonFormatter {
    #[inline(always)]
    fn write_string_fragment<W: ?Sized + io::Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
      let bytes = fragment.as_bytes();
      let mut idx = 0usize;
      if bytes.len() >= 8 {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
          let w = u64::from_le_bytes(*chunk);
          let m = (w | w.wrapping_add(SWAR_LO)) & SWAR_HI;
          if m != 0 {
            return write_sanitized_fragment_slow(writer, bytes, idx + (m.trailing_zeros() >> 3) as usize);
          }
          idx += 8;
        }
        if let Some(rel) = rem.iter().position(|&b| b >= 0x7F) {
          return write_sanitized_fragment_slow(writer, bytes, idx + rel);
        }
      } else if let Some(rel) = bytes.iter().position(|&b| b >= 0x7F) {
        return write_sanitized_fragment_slow(writer, bytes, rel);
      }
      writer.write_all(bytes)
    }
  }

  #[inline(never)]
  fn write_sanitized_fragment_slow<W: ?Sized + io::Write>(writer: &mut W, bytes: &[u8], hit: usize) -> io::Result<()> {
    let (mut start, mut i) = (0usize, hit);
    while i < bytes.len() {
      let b = bytes[i];
      if b == 0x7F {
        writer.write_all(&bytes[start..i])?;
        writer.write_all(b"\\u007f")?;
        i += 1;
        start = i;
      } else if matches!(b, 0xC2 | 0xD8 | 0xE2) {
        if let Some((cp, width)) = match_utf8_control(bytes, i, false) {
          writer.write_all(&bytes[start..i])?;
          if cp <= 0x9F {
            writer.write_all(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(cp >> 4) as usize], HEX_LOWER[(cp & 0xF) as usize]])?;
          } else {
            let e = encode_u_brace(cp);
            writer.write_all(&[b'\\', e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]])?;
          }
          i += width;
          start = i;
        } else {
          i += if b == 0xE2 { 3 } else { 2 };
        }
      } else {
        i += utf8_char_width(b);
      }
    }
    writer.write_all(&bytes[start..])
  }

  enum JsonTs<'a> {
    None,
    Str(&'a str),
    Epoch(u64),
  }

  #[cold]
  #[inline(never)]
  fn serialize_span_fields<S: serde::ser::SerializeStruct>(st: &mut S, msg: &Message, ctx: crate::trace::SpanContext) -> Result<(), S::Error> {
    if let Some(span_name) = msg.span_name.as_deref() {
      st.serialize_field("span_name", span_name)?;
    }
    st.serialize_field("trace_id", &encode_hex_lower(&ctx.trace_id()))?;
    st.serialize_field("span_id", &encode_hex_lower(&ctx.span_id()))?;
    if ctx.trace_flags() != 0 {
      st.serialize_field("trace_flags", &ctx.trace_flags())?;
    }
    Ok(())
  }

  struct JsonMessage<'a>(&'a Message, JsonTs<'a>);
  impl Serialize for JsonMessage<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      let msg = self.0;
      let mut st = serializer.serialize_struct("Message", 11)?;
      st.serialize_field("sn", &msg.sn)?;
      match self.1 {
        JsonTs::None => {}
        JsonTs::Str(s) => st.serialize_field("ts", s)?,
        JsonTs::Epoch(n) => st.serialize_field("ts", &n)?,
      }
      st.serialize_field("name", msg.name.as_ref())?;
      st.serialize_field("type", &msg.kind)?;
      st.serialize_field("level", &msg.level)?;
      st.serialize_field("args", &SerArgs::<true>(&msg.args))?;
      st.serialize_field("bindings", &SerBindings::<true>(&msg.bindings))?;
      if let Some(ctx) = msg.valid_span_context() {
        serialize_span_fields(&mut st, msg, ctx)?;
      }
      st.end()
    }
  }

  #[inline]
  pub(super) fn write_json_record(scratch: &mut super::EncodeScratch, msg: &Message, timestamps: bool, timestamp_format: TimestampFormat) -> Result<(), String> {
    let ts = if !timestamps {
      JsonTs::None
    } else {
      match timestamp_format {
        TimestampFormat::Iso8601 if scratch.update_civil_ts(msg.ts) => JsonTs::Str(std::str::from_utf8(&scratch.last_iso_ansi[4..28]).unwrap_or("")),
        TimestampFormat::TimeOnly => {
          scratch.update_civil_ts(msg.ts);
          JsonTs::Str(std::str::from_utf8(&scratch.last_iso_ansi[15..27]).unwrap_or(""))
        }
        TimestampFormat::Iso8601 | TimestampFormat::EpochMs => JsonTs::Epoch(msg.ts),
      }
    };
    let out = &mut scratch.buf;
    let base = out.len();
    out.reserve(256);
    let mut ser = serde_json::Serializer::with_formatter(&mut *out, SanitizedJsonFormatter);
    if let Err(err) = JsonMessage(msg, ts).serialize(&mut ser) {
      out.truncate(base);
      return Err(err.to_string());
    }
    out.push(b'\n');
    Ok(())
  }
}

struct VecFlavor<'a>(&'a mut Vec<u8>);
impl postcard::ser_flavors::Flavor for VecFlavor<'_> {
  type Output = ();
  #[inline(always)]
  fn try_push(&mut self, data: u8) -> postcard::Result<()> {
    self.0.push(data);
    Ok(())
  }
  #[inline(always)]
  fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
    match data {
      [b] => self.0.push(*b),
      _ => self.0.extend_from_slice(data),
    }
    Ok(())
  }
  #[inline(always)]
  fn finalize(self) -> postcard::Result<()> {
    Ok(())
  }
}

struct PostcardMessage<'a>(&'a Message);
impl Serialize for PostcardMessage<'_> {
  #[inline(always)]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let msg = self.0;
    let mut st = serializer.serialize_struct("Message", 11)?;
    st.serialize_field("sn", &msg.sn)?;
    st.serialize_field("ts", &msg.ts)?;
    st.serialize_field("name", msg.name.as_ref())?;
    st.serialize_field("type", &(msg.kind as u8))?;
    st.serialize_field("level", &msg.level)?;
    st.serialize_field("args", &SerArgs::<false>(&msg.args))?;
    st.serialize_field("bindings", &SerBindings::<false>(&msg.bindings))?;
    if let Some(ctx) = msg.valid_span_context() {
      st.serialize_field("trace_id", &Some(ctx.trace_id()))?;
      st.serialize_field("span_id", &Some(ctx.span_id()))?;
      st.serialize_field("trace_flags", &ctx.trace_flags())?;
      st.serialize_field("span_name", &msg.span_name.as_deref())?;
    } else {
      st.serialize_field("span", &(0u8, 0u8, 0u8, 0u8))?;
    }
    st.end()
  }
}

#[inline]
pub(crate) fn encode_message_postcard_into(out: &mut Vec<u8>, msg: &Message) -> Result<(), ()> {
  let base = out.len();
  out.reserve(128);
  if postcard::serialize_with_flavor(&PostcardMessage(msg), VecFlavor(out)).is_err() {
    out.truncate(base);
    return Err(());
  }
  Ok(())
}

#[inline]
fn write_postcard_record(out: &mut Vec<u8>, msg: &Message) -> Result<(), String> {
  let base = out.len();
  out.reserve(132);
  out.extend_from_slice(&[0u8; 4]);
  if encode_message_postcard_into(out, msg).is_err() {
    out.truncate(base);
    return Err(depth_exceeded_err());
  }
  let Ok(len) = u32::try_from(out.len() - base - 4) else {
    out.truncate(base);
    return Err("postcard frame > u32".into());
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

pub struct EncodeScratch {
  buf: Vec<u8>,
  last_day: u64,
  last_day_valid: bool,
  last_sec_start: u64,
  last_ts: u64,
  last_iso_ansi: [u8; 33],
  last_epoch_ts: u64,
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
      last_ts: u64::MAX,
      last_iso_ansi: *b"\x1b[2m1970-01-01T00:00:00.000Z\x1b[0m ",
      last_epoch_ts: u64::MAX,
      last_epoch_ts_len: 0,
      last_epoch_ts_buf: [0u8; 20],
    }
  }
  #[inline]
  fn resolve_ts(&mut self, timestamps: bool, format: TimestampFormat, ts: u64) -> TsKind {
    if !timestamps {
      return TsKind::None;
    }
    match format {
      TimestampFormat::Iso8601 if self.update_civil_ts(ts) => TsKind::Iso,
      TimestampFormat::TimeOnly => {
        self.update_civil_ts(ts);
        TsKind::Time
      }
      TimestampFormat::Iso8601 | TimestampFormat::EpochMs => TsKind::Epoch(self.update_epoch_ts(ts)),
    }
  }
  #[inline]
  fn update_civil_ts(&mut self, ts: u64) -> bool {
    if self.last_ts != ts || ts == u64::MAX {
      let ms = if self.last_ts != u64::MAX && ts.wrapping_sub(self.last_sec_start) < 1_000 {
        (ts - self.last_sec_start) as u32
      } else {
        let day = ts / 86_400_000;
        if day != self.last_day {
          self.last_day = day;
          self.last_day_valid = format_ymd(day as i64).inspect(|ymd| self.last_iso_ansi[4..14].copy_from_slice(ymd)).is_some();
        }
        let day_ms = (ts % 86_400_000) as u32;
        let (secs, ms) = (day_ms / 1_000, day_ms % 1_000);
        let (h, m, s) = ((secs / 3_600) as usize * 2, ((secs % 3_600) / 60) as usize * 2, (secs % 60) as usize * 2);
        let l = &DEC_DIGITS_LUT;
        self.last_iso_ansi[15..23].copy_from_slice(&[l[h], l[h + 1], b':', l[m], l[m + 1], b':', l[s], l[s + 1]]);
        self.last_sec_start = ts - u64::from(ms);
        ms
      };
      let ms_lo = ((ms % 100) as usize) * 2;
      self.last_iso_ansi[24..27].copy_from_slice(&[b'0' + (ms / 100) as u8, DEC_DIGITS_LUT[ms_lo], DEC_DIGITS_LUT[ms_lo + 1]]);
      self.last_ts = ts;
    }
    self.last_day_valid
  }
  #[inline]
  fn update_epoch_ts(&mut self, ts: u64) -> usize {
    if self.last_epoch_ts != ts || ts == u64::MAX {
      let mut tmp = [0u8; 20];
      let slice = fmt_u64(ts, &mut tmp);
      self.last_epoch_ts_buf[..slice.len()].copy_from_slice(slice);
      (self.last_epoch_ts_len, self.last_epoch_ts) = (slice.len() as u8, ts);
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
  thread_local! {
    static ENCODE_SCRATCH: RefCell<EncodeScratch> = const { RefCell::new(EncodeScratch::new_const()) };
  }
  let mut f = Some(f);
  let mut run = |s: &mut EncodeScratch| encode_record_into(opts, msg, s).and_then(|()| f.take().ok_or_else(|| "encode callback already consumed".into()).and_then(|cb| cb(s.as_bytes())));
  if let Ok(Some(res)) = ENCODE_SCRATCH.try_with(|cell| {
    let mut scratch = cell.try_borrow_mut().ok()?;
    let res = run(&mut scratch);
    scratch.maybe_shrink(64 * 1024);
    Some(res)
  }) {
    return res;
  }
  run(&mut EncodeScratch::new(256))
}

pub fn encode_record_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  scratch.buf.clear();
  match opts.format {
    OutputFormat::Pretty => write_pretty(scratch, msg, opts.timestamps, opts.timestamp_format, opts.ansi)?,
    #[cfg(feature = "json")]
    OutputFormat::Json => json_codec::write_json_record(scratch, msg, opts.timestamps, opts.timestamp_format)?,
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => return Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => write_postcard_record(&mut scratch.buf, msg)?,
  }
  Ok(())
}

pub fn encode_record(opts: FormatOptions, msg: &Message) -> Result<Vec<u8>, String> {
  let mut scratch = EncodeScratch::new(256);
  encode_record_into(opts, msg, &mut scratch)?;
  Ok(scratch.buf)
}
