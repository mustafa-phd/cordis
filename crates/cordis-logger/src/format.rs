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
      i += if b >= 0xF0 {
        4
      } else if b >= 0xE0 {
        3
      } else if b >= 0xC0 {
        2
      } else {
        1
      };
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

#[inline]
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

#[cfg(feature = "json")]
mod json_ser {
  use serde::Serializer as _;

  use super::{
    CHAR_CLASS, DEFAULT_MAX_POSTCARD_DEPTH, HEX_LOWER, TimestampFormat, TsKind, depth_exceeded_err, encode_hex_lower, encode_u_brace, match_utf8_control, push_i64, push_u64, swar_escape_mask,
    swar_skip_clean,
  };
  use crate::message::{LogValue, Message};

  enum JsonValErr {
    NonFinite,
    DepthExceeded,
  }

  const JSON_TYPE_LEVEL: [&[u8]; 5] =
    [b",\"type\":\"error\",\"level\":", b",\"type\":\"warn\",\"level\":", b",\"type\":\"info\",\"level\":", b",\"type\":\"debug\",\"level\":", b",\"type\":\"trace\",\"level\":"];

  #[cold]
  fn non_finite_err() -> String {
    "cannot serialize non-finite float to JSON".into()
  }

  #[inline(never)]
  fn write_json_str_slow(out: &mut Vec<u8>, bytes: &[u8], hit: usize) {
    out.push(b'"');
    let (mut start, mut i) = (0usize, hit);
    while i < bytes.len() {
      swar_skip_clean(bytes, &mut i);
      if i >= bytes.len() {
        break;
      }
      let b = bytes[i];
      let cls = CHAR_CLASS[b as usize];
      if (cls & 2) != 0 {
        out.extend_from_slice(&bytes[start..i]);
        match b {
          b'"' => out.extend_from_slice(b"\\\""),
          b'\\' => out.extend_from_slice(b"\\\\"),
          0x08 => out.extend_from_slice(b"\\b"),
          0x09 => out.extend_from_slice(b"\\t"),
          0x0A => out.extend_from_slice(b"\\n"),
          0x0C => out.extend_from_slice(b"\\f"),
          0x0D => out.extend_from_slice(b"\\r"),
          c => out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(c >> 4) as usize], HEX_LOWER[(c & 0xF) as usize]]),
        }
        i += 1;
        start = i;
      } else if (cls & 4) != 0 {
        if let Some((cp, width)) = match_utf8_control(bytes, i, false) {
          out.extend_from_slice(&bytes[start..i]);
          if cp <= 0x9F {
            out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(cp >> 4) as usize], HEX_LOWER[(cp & 0xF) as usize]]);
          } else {
            let e = encode_u_brace(cp);
            out.extend_from_slice(&[b'\\', e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
          }
          i += width;
          start = i;
        } else {
          i += if b == 0xE2 { 3 } else { 2 };
        }
      } else {
        i += if b >= 0xF0 {
          4
        } else if b >= 0xE0 {
          3
        } else if b >= 0xC0 {
          2
        } else {
          1
        };
      }
    }
    out.extend_from_slice(&bytes[start..]);
    out.push(b'"');
  }

  #[inline]
  fn write_json_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let mut idx = 0;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
      let m = swar_escape_mask(u64::from_le_bytes(*chunk));
      if m != 0 {
        return write_json_str_slow(out, bytes, idx + (m.trailing_zeros() >> 3) as usize);
      }
      idx += 8;
    }
    for (rel, &b) in rem.iter().enumerate() {
      if (CHAR_CLASS[b as usize] & (2 | 8)) != 0 {
        return write_json_str_slow(out, bytes, idx + rel);
      }
    }
    out.push(b'"');
    out.extend_from_slice(bytes);
    out.push(b'"');
  }

  #[cold]
  #[inline(never)]
  fn write_json_val_nested(out: &mut Vec<u8>, v: &LogValue, depth: usize) -> Result<(), JsonValErr> {
    if depth > DEFAULT_MAX_POSTCARD_DEPTH {
      return Err(JsonValErr::DepthExceeded);
    }
    match v {
      LogValue::Array(items) => {
        out.push(b'[');
        for (i, item) in items.iter().enumerate() {
          if i > 0 {
            out.push(b',');
          }
          match item {
            LogValue::Array(_) | LogValue::Object(_) => write_json_val_nested(out, item, depth + 1)?,
            _ => write_json_val(out, item)?,
          }
        }
        out.push(b']');
      }
      LogValue::Object(map) => {
        out.push(b'{');
        for (i, (k, val)) in map.iter().enumerate() {
          if i > 0 {
            out.push(b',');
          }
          write_json_str(out, k);
          out.push(b':');
          match val {
            LogValue::Array(_) | LogValue::Object(_) => write_json_val_nested(out, val, depth + 1)?,
            _ => write_json_val(out, val)?,
          }
        }
        out.push(b'}');
      }
      _ => write_json_val(out, v)?,
    }
    Ok(())
  }

  #[inline(always)]
  fn write_json_val(out: &mut Vec<u8>, v: &LogValue) -> Result<(), JsonValErr> {
    match v {
      LogValue::String(s) => write_json_str(out, s),
      LogValue::Int(n) => push_i64(out, *n),
      LogValue::Uint(n) => push_u64(out, *n),
      LogValue::Float(f) if f.is_finite() && serde_json::Serializer::new(&mut *out).serialize_f64(*f).is_ok() => {}
      LogValue::Float(_) => return Err(JsonValErr::NonFinite),
      LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
      LogValue::Null => out.extend_from_slice(b"null"),
      LogValue::Array(_) | LogValue::Object(_) => return write_json_val_nested(out, v, 1),
    }
    Ok(())
  }

  pub(super) fn write_json_record(scratch: &mut super::EncodeScratch, msg: &Message, timestamps: bool, timestamp_format: TimestampFormat) -> Result<(), String> {
    let ts_kind = scratch.resolve_ts(timestamps, timestamp_format, msg.ts);
    let out = &mut scratch.buf;
    let base = out.len();
    out.extend_from_slice(b"{\"sn\":");
    push_u64(out, msg.sn);
    match ts_kind {
      TsKind::None => {}
      TsKind::Iso | TsKind::Time => {
        out.extend_from_slice(b",\"ts\":\"");
        out.extend_from_slice(if matches!(ts_kind, TsKind::Iso) { &scratch.last_iso_ansi[4..28] } else { &scratch.last_iso_ansi[15..27] });
        out.push(b'"');
      }
      TsKind::Epoch(len) => {
        out.extend_from_slice(b",\"ts\":");
        out.extend_from_slice(&scratch.last_epoch_ts_buf[..len]);
      }
    }
    out.extend_from_slice(b",\"name\":");
    write_json_str(out, &msg.name);
    out.extend_from_slice(JSON_TYPE_LEVEL[msg.kind as usize]);
    push_u64(out, u64::from(msg.level));
    out.extend_from_slice(b",\"args\":[");
    let mut write_body = || -> Result<(), JsonValErr> {
      for (i, v) in msg.args.iter().enumerate() {
        if i > 0 {
          out.push(b',');
        }
        write_json_val(out, v)?;
      }
      out.extend_from_slice(b"],\"bindings\":{");
      let mut first = true;
      msg.bindings.try_for_each_entry(|k, v| {
        if !std::mem::replace(&mut first, false) {
          out.push(b',');
        }
        write_json_str(out, k);
        out.push(b':');
        write_json_val(out, v)
      })
    };
    if let Err(err) = write_body() {
      out.truncate(base);
      return Err(match err {
        JsonValErr::NonFinite => non_finite_err(),
        JsonValErr::DepthExceeded => depth_exceeded_err(),
      });
    }
    out.push(b'}');
    if let Some(ctx) = msg.valid_span_context() {
      if let Some(span_name) = msg.span_name.as_deref() {
        out.extend_from_slice(b",\"span_name\":");
        write_json_str(out, span_name);
      }
      out.extend_from_slice(b",\"trace_id\":\"");
      out.extend_from_slice(encode_hex_lower(&ctx.trace_id()).as_bytes());
      out.extend_from_slice(b"\",\"span_id\":\"");
      out.extend_from_slice(encode_hex_lower(&ctx.span_id()).as_bytes());
      out.push(b'"');
      if ctx.trace_flags() != 0 {
        out.extend_from_slice(b",\"trace_flags\":");
        push_u64(out, u64::from(ctx.trace_flags()));
      }
    }
    out.extend_from_slice(b"}\n");
    Ok(())
  }
}

#[inline]
fn push_varint(out: &mut Vec<u8>, mut v: u64) {
  while v >= 0x80 {
    out.push((v as u8) | 0x80);
    v >>= 7;
  }
  out.push(v as u8);
}
#[inline]
fn push_pc_str(out: &mut Vec<u8>, s: &str) {
  push_varint(out, s.len() as u64);
  out.extend_from_slice(s.as_bytes());
}
#[cold]
#[inline(never)]
fn push_pc_val_nested(out: &mut Vec<u8>, v: &LogValue, depth: usize) -> Result<(), ()> {
  if depth > DEFAULT_MAX_POSTCARD_DEPTH {
    return Err(());
  }
  match v {
    LogValue::Array(items) => {
      out.push(6);
      push_varint(out, items.len() as u64);
      for item in items {
        match item {
          LogValue::Array(_) | LogValue::Object(_) => push_pc_val_nested(out, item, depth + 1)?,
          _ => push_pc_val(out, item)?,
        }
      }
    }
    LogValue::Object(map) => {
      out.push(7);
      push_varint(out, map.len() as u64);
      for (k, val) in map {
        push_pc_str(out, k);
        match val {
          LogValue::Array(_) | LogValue::Object(_) => push_pc_val_nested(out, val, depth + 1)?,
          _ => push_pc_val(out, val)?,
        }
      }
    }
    _ => push_pc_val(out, v)?,
  }
  Ok(())
}

#[inline(always)]
fn push_pc_val(out: &mut Vec<u8>, v: &LogValue) -> Result<(), ()> {
  match v {
    LogValue::String(s) => {
      out.push(0);
      push_pc_str(out, s);
    }
    LogValue::Int(n) => {
      out.push(1);
      push_varint(out, ((*n << 1) ^ (*n >> 63)) as u64);
    }
    LogValue::Uint(n) => {
      out.push(2);
      push_varint(out, *n);
    }
    LogValue::Float(f) => {
      out.push(3);
      out.extend_from_slice(&f.to_le_bytes());
    }
    LogValue::Bool(b) => out.extend_from_slice(&[4, u8::from(*b)]),
    LogValue::Null => out.push(5),
    LogValue::Array(_) | LogValue::Object(_) => return push_pc_val_nested(out, v, 1),
  }
  Ok(())
}

#[inline]
pub(crate) fn encode_message_postcard_into(out: &mut Vec<u8>, msg: &Message) -> Result<(), ()> {
  let base = out.len();
  push_varint(out, msg.sn);
  push_varint(out, msg.ts);
  push_pc_str(out, &msg.name);
  out.extend_from_slice(&[msg.kind as u8, msg.level]);
  push_varint(out, msg.args.len() as u64);
  for arg in &msg.args {
    if push_pc_val(out, arg).is_err() {
      out.truncate(base);
      return Err(());
    }
  }
  push_varint(out, msg.bindings.len() as u64);
  if msg
    .bindings
    .try_for_each_entry(|k, v| {
      push_pc_str(out, k);
      push_pc_val(out, v)
    })
    .is_err()
  {
    out.truncate(base);
    return Err(());
  }
  if let Some(ctx) = msg.valid_span_context() {
    out.push(1);
    out.extend_from_slice(&ctx.trace_id());
    out.push(1);
    out.extend_from_slice(&ctx.span_id());
    out.push(ctx.trace_flags());
    match msg.span_name.as_deref() {
      Some(sn) => {
        out.push(1);
        push_pc_str(out, sn);
      }
      None => out.push(0),
    }
  } else {
    out.extend_from_slice(&[0, 0, 0, 0]);
  }
  Ok(())
}

#[inline]
fn write_postcard_record(out: &mut Vec<u8>, msg: &Message) -> Result<(), String> {
  let base = out.len();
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
    OutputFormat::Json => json_ser::write_json_record(scratch, msg, opts.timestamps, opts.timestamp_format)?,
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
