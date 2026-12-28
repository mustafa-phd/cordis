use cordis_integrity::HEX_LOWER;
use cordis_integrity::ascii::{DEC_DIGITS_LUT, fmt_i64, fmt_u64, has_byte_swar_mask};
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, encode_hex_lower, encode_postcard_into_bounded};
use serde::{Deserialize, Serialize};

use crate::message::{LogValue, Message};
use crate::sink::ExporterConfig;

pub const DEFAULT_MAX_ENCODED_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) enum EncErr {
  MaxBytes,
  Depth,
}

#[cold]
fn enc_err_msg(err: EncErr, max_bytes: usize) -> String {
  match err {
    EncErr::MaxBytes => format!("encoded record exceeds maximum of {max_bytes} bytes"),
    EncErr::Depth => format!("log value nesting depth exceeds maximum of {DEFAULT_MAX_POSTCARD_DEPTH}"),
  }
}

#[cold]
fn check_val_depth_nested(v: &LogValue, depth: usize) -> Result<(), EncErr> {
  match v {
    LogValue::Array(_) | LogValue::Object(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => Err(EncErr::Depth),
    LogValue::Array(items) => items.iter().try_for_each(|x| check_val_depth_nested(x, depth + 1)),
    LogValue::Object(map) => map.values().try_for_each(|x| check_val_depth_nested(x, depth + 1)),
    _ => Ok(()),
  }
}

#[inline(always)]
fn check_val_depth(v: &LogValue) -> Result<(), EncErr> {
  match v {
    LogValue::Array(_) | LogValue::Object(_) => check_val_depth_nested(v, 0),
    _ => Ok(()),
  }
}

pub(crate) fn check_msg_depth(msg: &Message) -> Result<(), EncErr> {
  msg.args.iter().try_for_each(check_val_depth)?;
  msg.bindings.try_for_each_entry(|_, v| check_val_depth(v))
}

#[inline(always)]
const fn check_cap(len: usize, add: usize, max_bytes: usize) -> Result<(), EncErr> {
  if len.saturating_add(add) <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
}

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

const CHAR_CLASS: [u8; 256] = {
  let (mut t, mut i) = ([0u8; 256], 0);
  while i < 256 {
    t[i] = match i as u8 {
      0..=0x1F | b'"' | b'\\' | 0x7F => 2,
      b' ' | b'=' => 1,
      0xC2 | 0xD8 | 0xE2 => 12,
      0x80..=0xFF => 8,
      _ => 0,
    };
    i += 1;
  }
  t
};
#[inline(always)]
fn skip_clean(bytes: &[u8], i: &mut usize) {
  const LO: u64 = 0x0101_0101_0101_0101;
  const HI: u64 = 0x8080_8080_8080_8080;
  for chunk in bytes[*i..].as_chunks::<8>().0 {
    let w = u64::from_le_bytes(*chunk);
    let m = (w | w.wrapping_sub(0x20 * LO) | w.wrapping_add(LO) | has_byte_swar_mask(w, b'"') | has_byte_swar_mask(w, b'\\')) & HI;
    if m != 0 {
      *i += (m.trailing_zeros() >> 3) as usize;
      break;
    }
    *i += 8;
  }
  while *i < bytes.len() && (CHAR_CLASS[bytes[*i] as usize] & 10) == 0 {
    *i += 1;
  }
}
pub(crate) fn format_ymd(days: i64) -> Option<[u8; 10]> {
  let (y, m, d) = cordis_core::civil_from_days(days);
  if !(0..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
    return None;
  }
  let (yh, yl, mi, di, l) = (((y / 100) as usize) * 2, ((y % 100) as usize) * 2, (m as usize) * 2, (d as usize) * 2, &DEC_DIGITS_LUT);
  Some([l[yh], l[yh + 1], l[yl], l[yl + 1], b'-', l[mi], l[mi + 1], b'-', l[di], l[di + 1]])
}
#[inline(always)]
fn push_u64(buf: &mut Vec<u8>, n: u64) {
  buf.extend_from_slice(fmt_u64(n, &mut [0u8; 20]));
}
#[inline(always)]
fn push_u_escape_braced(out: &mut Vec<u8>, c: u16) {
  let h = [HEX_LOWER[((c >> 12) & 0xF) as usize], HEX_LOWER[((c >> 8) & 0xF) as usize], HEX_LOWER[((c >> 4) & 0xF) as usize], HEX_LOWER[(c & 0xF) as usize]];
  out.extend_from_slice(&[b'\\', b'u', b'{', h[0], h[1], h[2], h[3], b'}']);
}
const fn is_control_cp(cp: u32, line_sep: bool) -> bool {
  matches!(cp, 0x0080..=0x009F | 0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069) || (line_sep && matches!(cp, 0x2028..=0x2029))
}
fn match_utf8_control(bytes: &[u8], i: usize, line_sep: bool) -> Option<(u16, usize)> {
  let (cp, width) = match bytes[i] {
    0xC2 if i + 1 < bytes.len() => (u32::from(bytes[i + 1]), 2),
    0xD8 if i + 1 < bytes.len() => (0x0600 | u32::from(bytes[i + 1] & 0x3F), 2),
    0xE2 if i + 2 < bytes.len() => (0x2000 | (u32::from(bytes[i + 1] & 0x3F) << 6) | u32::from(bytes[i + 2] & 0x3F), 3),
    _ => return None,
  };
  is_control_cp(cp, line_sep).then_some((cp as u16, width))
}
#[inline]
fn push_str(out: &mut Vec<u8>, input: &str, max_bytes: usize) -> Result<(), EncErr> {
  let bytes = input.as_bytes();
  if bytes.is_empty() {
    check_cap(out.len(), 2, max_bytes)?;
    out.extend_from_slice(b"\"\"");
  } else {
    check_cap(out.len(), bytes.len(), max_bytes)?;
    let flags = bytes.iter().fold(0u8, |acc, &b| acc | CHAR_CLASS[b as usize]);
    if (flags & 10) != 0 {
      return push_escaped_slow(out, input, usize::from(flags), max_bytes);
    } else if (flags & 1) != 0 {
      check_cap(out.len(), bytes.len().saturating_add(2), max_bytes)?;
      out.push(b'"');
      out.extend_from_slice(bytes);
      out.push(b'"');
    } else {
      out.extend_from_slice(bytes);
    }
  }
  Ok(())
}
#[inline(never)]
fn push_escaped_slow(out: &mut Vec<u8>, input: &str, flags: usize, max_bytes: usize) -> Result<(), EncErr> {
  let bytes = input.as_bytes();
  let mut hit = 0;
  skip_clean(bytes, &mut hit);
  let mut i = if (flags & 1) != 0 || bytes[hit] < 0x80 || match_utf8_control(bytes, hit, true).is_some() {
    hit
  } else if let Some(rel) = input[hit..].find(|c: char| c.is_whitespace() || matches!(c, '=' | '"' | '\\') || (c.is_control() && c != '\t') || is_control_cp(c as u32, true)) {
    hit + rel
  } else {
    out.extend_from_slice(bytes);
    return Ok(());
  };
  check_cap(out.len(), 1, max_bytes)?;
  out.push(b'"');
  let mut start = 0;
  while i < bytes.len() {
    if (CHAR_CLASS[bytes[i] as usize] & 10) == 0 {
      skip_clean(bytes, &mut i);
      if i >= bytes.len() {
        break;
      }
    }
    let (b, cls) = (bytes[i], CHAR_CLASS[bytes[i] as usize]);
    if (cls & 2) != 0 && b != b'\t' {
      check_cap(out.len(), (i - start).saturating_add(8), max_bytes)?;
      out.extend_from_slice(&bytes[start..i]);
      match b {
        b'"' => out.extend_from_slice(b"\\\""),
        b'\\' => out.extend_from_slice(b"\\\\"),
        b'\n' => out.extend_from_slice(b"\\n"),
        b'\r' => out.extend_from_slice(b"\\r"),
        0x1B => out.extend_from_slice(b"\\x1b"),
        _ => push_u_escape_braced(out, u16::from(b)),
      }
      (i, start) = (i + 1, i + 1);
    } else if (cls & 4) != 0
      && let Some((cp, width)) = match_utf8_control(bytes, i, true)
    {
      check_cap(out.len(), (i - start).saturating_add(8), max_bytes)?;
      out.extend_from_slice(&bytes[start..i]);
      push_u_escape_braced(out, cp);
      (i, start) = (i + width, i + width);
    } else {
      i += if b < 0x80 { 1 } else { 1 + usize::from(b >= 0xC0) + usize::from(b >= 0xE0) + usize::from(b >= 0xF0) };
    }
  }
  check_cap(out.len(), (bytes.len() - start).saturating_add(1), max_bytes)?;
  out.extend_from_slice(&bytes[start..]);
  out.push(b'"');
  Ok(())
}
#[inline(always)]
fn write_val(out: &mut Vec<u8>, v: &LogValue, max_bytes: usize) -> Result<(), EncErr> {
  match v {
    LogValue::String(s) => return push_str(out, s, max_bytes),
    LogValue::Int(n) => out.extend_from_slice(fmt_i64(*n, &mut [0u8; 21])),
    LogValue::Uint(n) => push_u64(out, *n),
    LogValue::Float(f) => {
      let abs = f.abs();
      if f.is_finite() && (abs == 0.0 || (1e-3..1e12).contains(&abs)) {
        let q = (abs * 1000.0).round() as u64;
        if (q as f64) / 1000.0 == abs {
          if f.is_sign_negative() {
            out.push(b'-');
          }
          push_u64(out, q / 1000);
          let frac = (q % 1000) as usize;
          if frac != 0 {
            let d = [b'.', b'0' + (frac / 100) as u8, b'0' + ((frac / 10) % 10) as u8, b'0' + (frac % 10) as u8];
            out.extend_from_slice(
              &d[..if d[3] != b'0' {
                4
              } else if d[2] != b'0' {
                3
              } else {
                2
              }],
            );
          }
          return Ok(());
        }
      }
      let _ = if f.is_finite() && !(1e-4..1e15).contains(&abs) { std::io::Write::write_fmt(out, format_args!("{f:e}")) } else { std::io::Write::write_fmt(out, format_args!("{f}")) };
    }
    LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    LogValue::Null => out.extend_from_slice(b"null"),
    _ => return write_val_nested(out, v, 0, max_bytes),
  }
  Ok(())
}
#[cold]
fn write_val_nested(out: &mut Vec<u8>, v: &LogValue, depth: usize, max_bytes: usize) -> Result<(), EncErr> {
  match v {
    LogValue::Array(_) | LogValue::Object(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => return Err(EncErr::Depth),
    LogValue::Array(items) => {
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b'[');
      items.iter().enumerate().try_for_each(|(i, x)| {
        if i > 0 {
          out.extend_from_slice(b", ");
        }
        write_val_nested(out, x, depth + 1, max_bytes)?;
        check_cap(out.len(), 0, max_bytes)
      })?;
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b']');
    }
    LogValue::Object(map) => {
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b'{');
      map.iter().enumerate().try_for_each(|(i, (k, val))| {
        if i > 0 {
          out.extend_from_slice(b", ");
        }
        push_str(out, k, max_bytes)?;
        check_cap(out.len(), 1, max_bytes)?;
        out.push(b'=');
        write_val_nested(out, val, depth + 1, max_bytes)?;
        check_cap(out.len(), 0, max_bytes)
      })?;
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b'}');
    }
    _ => write_val(out, v, max_bytes)?,
  }
  Ok(())
}
#[inline(always)]
fn write_text_body(out: &mut Vec<u8>, msg: &Message, max_bytes: usize) -> Result<(), EncErr> {
  (|| {
    for (i, arg) in msg.args.iter().enumerate() {
      if i > 0 {
        out.push(b' ');
      }
      write_val(out, arg, max_bytes)?;
      if out.len() > max_bytes {
        return Err(EncErr::MaxBytes);
      }
    }
    msg.bindings.try_for_each_entry(|k, v| {
      out.push(b' ');
      push_str(out, k, max_bytes)?;
      out.push(b'=');
      write_val(out, v, max_bytes)?;
      if out.len() <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
    })?;
    if let Some(ctx) = msg.valid_span_context() {
      if let Some(sn) = msg.span_name.as_deref() {
        out.extend_from_slice(b" span_name=");
        push_str(out, sn, max_bytes)?;
      }
      let (tid, sid) = (encode_hex_lower(&ctx.trace_id()), encode_hex_lower(&ctx.span_id()));
      [b" trace_id=".as_slice(), tid.as_bytes(), b" span_id=", sid.as_bytes()].into_iter().for_each(|s| out.extend_from_slice(s));
    }
    out.push(b'\n');
    check_cap(out.len(), 0, max_bytes)
  })()
  .inspect_err(|_| out.clear())
}
#[inline(always)]
fn push_ts(scratch: &mut EncodeScratch, ts: u64, fmt: TimestampFormat, ansi: bool) {
  let iso_ok = !matches!(fmt, TimestampFormat::EpochMs) && scratch.update_civil_ts(ts);
  let out = &mut scratch.buf;
  if matches!(fmt, TimestampFormat::Iso8601) && iso_ok {
    return if ansi {
      out.extend_from_slice(&scratch.last_iso_ansi);
    } else {
      out.extend_from_slice(&scratch.last_iso_ansi[4..28]);
      out.push(b' ');
    };
  }
  if ansi {
    out.extend_from_slice(b"\x1b[2m");
  }
  if matches!(fmt, TimestampFormat::TimeOnly) {
    out.extend_from_slice(&scratch.last_iso_ansi[15..27])
  } else {
    push_u64(out, ts)
  }
  out.extend_from_slice(if ansi { b"\x1b[0m " } else { b" " });
}

#[cfg(feature = "json")]
mod json_ser {
  use std::io::{self, Write as _};

  use cordis_integrity::HEX_LOWER;
  use serde::Serialize;
  use serde::ser::{Error as _, SerializeMap as _, SerializeSeq as _};

  use super::{EncErr, EncodeScratch, FormatOptions, TimestampFormat, check_msg_depth, enc_err_msg, match_utf8_control};
  use crate::level::LoggerType;
  use crate::message::{Bindings, LogValue, Message};

  struct BoundedVecWriter<'a> {
    buf: &'a mut Vec<u8>,
    max_bytes: usize,
    overflow: bool,
  }
  impl io::Write for BoundedVecWriter<'_> {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
      if self.buf.len().saturating_add(data.len()) > self.max_bytes {
        self.overflow = true;
        return Err(io::Error::new(io::ErrorKind::WriteZero, "max bytes exceeded"));
      }
      self.buf.extend_from_slice(data);
      Ok(data.len())
    }
    #[inline]
    fn flush(&mut self) -> io::Result<()> {
      Ok(())
    }
  }

  struct SafeJsonFormatter;
  impl serde_json::ser::Formatter for SafeJsonFormatter {
    #[inline]
    fn write_string_fragment<W: ?Sized + io::Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
      let bytes = fragment.as_bytes();
      if !bytes.iter().any(|&b| matches!(b, 0x7F | 0xC2 | 0xD8 | 0xE2)) {
        return writer.write_all(bytes);
      }
      let (mut i, mut start) = (0, 0);
      while i < bytes.len() {
        let b = bytes[i];
        if b == 0x7F {
          if start < i {
            writer.write_all(&bytes[start..i])?;
          }
          writer.write_all(b"\\u007f")?;
          (i, start) = (i + 1, i + 1);
        } else if matches!(b, 0xC2 | 0xD8 | 0xE2)
          && let Some((cp, width)) = match_utf8_control(bytes, i, false)
        {
          if start < i {
            writer.write_all(&bytes[start..i])?;
          }
          let esc = [b'\\', b'u', HEX_LOWER[((cp >> 12) & 0xF) as usize], HEX_LOWER[((cp >> 8) & 0xF) as usize], HEX_LOWER[((cp >> 4) & 0xF) as usize], HEX_LOWER[(cp & 0xF) as usize]];
          writer.write_all(&esc)?;
          (i, start) = (i + width, i + width);
        } else {
          i += if b < 0x80 { 1 } else { 1 + usize::from(b >= 0xC0) + usize::from(b >= 0xE0) + usize::from(b >= 0xF0) };
        }
      }
      if start < bytes.len() {
        writer.write_all(&bytes[start..])?;
      }
      Ok(())
    }
  }

  struct JsonLogValue<'a>(&'a LogValue);
  impl Serialize for JsonLogValue<'_> {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
      match self.0 {
        LogValue::String(s) => ser.serialize_str(s),
        LogValue::Int(n) => ser.serialize_i64(*n),
        LogValue::Uint(n) => ser.serialize_u64(*n),
        LogValue::Float(f) => {
          if f.is_finite() {
            ser.serialize_f64(*f)
          } else {
            Err(S::Error::custom("cannot serialize non-finite float to JSON"))
          }
        }
        LogValue::Bool(b) => ser.serialize_bool(*b),
        LogValue::Null => ser.serialize_unit(),
        LogValue::Array(items) => {
          let mut seq = ser.serialize_seq(Some(items.len()))?;
          for item in items {
            seq.serialize_element(&JsonLogValue(item))?;
          }
          seq.end()
        }
        LogValue::Object(map) => {
          let mut m = ser.serialize_map(Some(map.len()))?;
          for (k, v) in map {
            m.serialize_entry(k, &JsonLogValue(v))?;
          }
          m.end()
        }
      }
    }
  }

  struct JsonArgs<'a>(&'a [LogValue]);
  impl Serialize for JsonArgs<'_> {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
      let mut seq = ser.serialize_seq(Some(self.0.len()))?;
      for item in self.0 {
        seq.serialize_element(&JsonLogValue(item))?;
      }
      seq.end()
    }
  }

  struct JsonBindings<'a>(&'a Bindings);
  impl Serialize for JsonBindings<'_> {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
      let mut map = ser.serialize_map(None)?;
      self.0.try_for_each_entry(|k, v| map.serialize_entry(k, &JsonLogValue(v)))?;
      map.end()
    }
  }

  enum JsonTs {
    Epoch(u64),
    Ascii([u8; 24], usize),
  }
  impl Serialize for JsonTs {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
      match self {
        Self::Epoch(ts) => ser.serialize_u64(*ts),
        Self::Ascii(buf, len) => ser.serialize_str(std::str::from_utf8(&buf[..*len]).unwrap_or("")),
      }
    }
  }

  struct HexBytes<const N: usize>([u8; N]);
  impl<const N: usize> Serialize for HexBytes<N> {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
      let mut buf = [0u8; 32];
      for (i, &b) in self.0.iter().enumerate() {
        buf[i * 2] = HEX_LOWER[(b >> 4) as usize];
        buf[i * 2 + 1] = HEX_LOWER[(b & 0x0F) as usize];
      }
      ser.serialize_str(std::str::from_utf8(&buf[..N * 2]).unwrap_or(""))
    }
  }

  #[derive(Serialize)]
  struct JsonEnvelope<'a> {
    sn: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    ts: Option<JsonTs>,
    name: &'a str,
    #[serde(rename = "type")]
    kind: LoggerType,
    level: u8,
    args: JsonArgs<'a>,
    bindings: JsonBindings<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: Option<HexBytes<16>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_id: Option<HexBytes<8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_flags: Option<u8>,
  }

  pub(super) fn encode_json_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
    let max_bytes = scratch.max_bytes;
    check_msg_depth(msg).map_err(|e| enc_err_msg(e, max_bytes))?;
    let ts = if opts.timestamps {
      let iso_ok = !matches!(opts.timestamp_format, TimestampFormat::EpochMs) && scratch.update_civil_ts(msg.ts);
      if matches!(opts.timestamp_format, TimestampFormat::EpochMs) || (matches!(opts.timestamp_format, TimestampFormat::Iso8601) && !iso_ok) {
        Some(JsonTs::Epoch(msg.ts))
      } else {
        let mut buf = [0u8; 24];
        let len = if matches!(opts.timestamp_format, TimestampFormat::TimeOnly) {
          buf[..12].copy_from_slice(&scratch.last_iso_ansi[15..27]);
          12
        } else {
          buf.copy_from_slice(&scratch.last_iso_ansi[4..28]);
          24
        };
        Some(JsonTs::Ascii(buf, len))
      }
    } else {
      None
    };
    let (span_name, trace_id, span_id, trace_flags) = match msg.valid_span_context() {
      Some(ctx) => (msg.span_name.as_deref(), Some(HexBytes(ctx.trace_id())), Some(HexBytes(ctx.span_id())), (ctx.trace_flags() != 0).then_some(ctx.trace_flags())),
      None => (None, None, None, None),
    };
    let env =
      JsonEnvelope { sn: msg.sn, ts, name: &msg.name, kind: msg.kind, level: msg.level, args: JsonArgs(&msg.args), bindings: JsonBindings(&msg.bindings), span_name, trace_id, span_id, trace_flags };
    scratch.buf.reserve(256.min(max_bytes));
    let mut writer = BoundedVecWriter { buf: &mut scratch.buf, max_bytes, overflow: false };
    let mut ser = serde_json::Serializer::with_formatter(&mut writer, SafeJsonFormatter);
    let res = env.serialize(&mut ser).map_err(|e| e.to_string()).and_then(|()| writer.write_all(b"\n").map_err(|e| e.to_string()));
    let overflow = writer.overflow;
    if let Err(err) = res {
      scratch.buf.clear();
      return Err(if overflow { enc_err_msg(EncErr::MaxBytes, max_bytes) } else { err });
    }
    Ok(())
  }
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
  max_bytes: usize,
  last_day: u64,
  last_day_valid: bool,
  last_sec_start: u64,
  last_ts: u64,
  last_iso_ansi: [u8; 33],
}
impl Default for EncodeScratch {
  fn default() -> Self {
    Self::EMPTY
  }
}
impl EncodeScratch {
  const EMPTY: Self = Self {
    buf: Vec::new(),
    max_bytes: DEFAULT_MAX_ENCODED_BYTES,
    last_day: u64::MAX,
    last_day_valid: false,
    last_sec_start: 0,
    last_ts: u64::MAX,
    last_iso_ansi: *b"\x1b[2m1970-01-01T00:00:00.000Z\x1b[0m ",
  };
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
        let (day_ms, l) = ((ts % 86_400_000) as u32, &DEC_DIGITS_LUT);
        let (secs, ms) = (day_ms / 1_000, day_ms % 1_000);
        let (h, m, s) = ((secs / 3_600) as usize * 2, ((secs % 3_600) / 60) as usize * 2, (secs % 60) as usize * 2);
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
  pub fn new(cap: usize) -> Self {
    Self::with_max_bytes(cap, DEFAULT_MAX_ENCODED_BYTES)
  }
  pub fn with_max_bytes(cap: usize, max_bytes: usize) -> Self {
    Self { buf: Vec::with_capacity(cap.min(max_bytes)), max_bytes, ..Self::EMPTY }
  }
  #[inline]
  pub const fn max_bytes(&self) -> usize {
    self.max_bytes
  }
  #[inline]
  pub fn capacity(&self) -> usize {
    self.buf.capacity()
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
pub(crate) fn with_encoded_record<R>(opts: FormatOptions, msg: &Message, f: impl FnOnce(&[u8]) -> R) -> Result<R, String> {
  thread_local! {
    static ENCODE_SCRATCH: std::cell::RefCell<EncodeScratch> = const { std::cell::RefCell::new(EncodeScratch::EMPTY) };
  }
  let mut f = Some(f);
  let mut run = |s: &mut EncodeScratch| encode_record_into(opts, msg, s).map(|()| f.take().unwrap()(s.as_bytes()));
  ENCODE_SCRATCH
    .try_with(|c| {
      c.try_borrow_mut().ok().map(|mut s| {
        let r = run(&mut s);
        s.maybe_shrink(64 * 1024);
        r
      })
    })
    .ok()
    .flatten()
    .unwrap_or_else(|| run(&mut EncodeScratch::new(256)))
}
pub fn encode_record_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  scratch.buf.clear();
  let max_bytes = scratch.max_bytes;
  match opts.format {
    OutputFormat::Pretty => {
      const ANSI: [&str; 5] = ["\x1b[1;31m[E]\x1b[0m ", "\x1b[33m[W]\x1b[0m ", "\x1b[32m[I]\x1b[0m ", "\x1b[36m[D]\x1b[0m ", "\x1b[90m[T]\x1b[0m "];
      const PLAIN: [&str; 5] = ["[E] ", "[W] ", "[I] ", "[D] ", "[T] "];
      if opts.timestamps {
        push_ts(scratch, msg.ts, opts.timestamp_format, opts.ansi);
      }
      let out = &mut scratch.buf;
      out.extend_from_slice((if opts.ansi { ANSI } else { PLAIN })[msg.kind as usize].as_bytes());
      push_str(out, &msg.name, max_bytes)
        .inspect_err(|_| out.clear())
        .and_then(|()| {
          out.push(b' ');
          write_text_body(out, msg, max_bytes)
        })
        .map_err(|e| enc_err_msg(e, max_bytes))
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => json_ser::encode_json_into(opts, msg, scratch),
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => {
      check_cap(0, 4, max_bytes).map_err(|e| enc_err_msg(e, max_bytes))?;
      check_msg_depth(msg).map_err(|e| enc_err_msg(e, max_bytes))?;
      let out = &mut scratch.buf;
      out.reserve(132.min(max_bytes));
      encode_postcard_into_bounded(msg, out, max_bytes - 4).map_err(|e| match e {
        PostcardDecodeError::PayloadTooLarge { .. } => enc_err_msg(EncErr::MaxBytes, max_bytes),
        other => other.to_string(),
      })?;
      let payload_len = out.len();
      let frame_len = u32::try_from(payload_len).map_err(|_| {
        out.clear();
        "postcard frame > u32".to_owned()
      })?;
      out.resize(payload_len + 4, 0);
      out.copy_within(..payload_len, 4);
      out[..4].copy_from_slice(&frame_len.to_be_bytes());
      Ok(())
    }
  }
}
pub fn encode_record(opts: FormatOptions, msg: &Message) -> Result<Vec<u8>, String> {
  let mut scratch = EncodeScratch::new(256);
  encode_record_into(opts, msg, &mut scratch).map(|()| scratch.buf)
}
