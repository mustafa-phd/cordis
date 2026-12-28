use cordis_integrity::HEX_LOWER;
use cordis_integrity::ascii::{DEC_DIGITS_LUT, fmt_i64, fmt_u64, has_byte_swar_mask};
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, encode_hex_lower};
use serde::{Deserialize, Serialize};

use crate::message::{LogValue, Message};
use crate::sink::ExporterConfig;

pub const DEFAULT_MAX_ENCODED_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) enum EncErr {
  MaxBytes,
  Depth,
  NonFiniteFloat,
}

#[cold]
fn enc_err_msg(err: EncErr, max_bytes: usize) -> String {
  match err {
    EncErr::MaxBytes => format!("encoded record exceeds maximum of {max_bytes} bytes"),
    EncErr::Depth => format!("log value nesting depth exceeds maximum of {DEFAULT_MAX_POSTCARD_DEPTH}"),
    EncErr::NonFiniteFloat => "cannot serialize non-finite float to JSON".into(),
  }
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
fn push_u_escape<const BRACED: bool>(out: &mut Vec<u8>, c: u16) {
  let h = [HEX_LOWER[((c >> 12) & 0xF) as usize], HEX_LOWER[((c >> 8) & 0xF) as usize], HEX_LOWER[((c >> 4) & 0xF) as usize], HEX_LOWER[(c & 0xF) as usize]];
  if BRACED { out.extend_from_slice(&[b'\\', b'u', b'{', h[0], h[1], h[2], h[3], b'}']) } else { out.extend_from_slice(&[b'\\', b'u', h[0], h[1], h[2], h[3]]) }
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
fn push_str<const JSON: bool>(out: &mut Vec<u8>, input: &str, max_bytes: usize) -> Result<(), EncErr> {
  let bytes = input.as_bytes();
  if JSON {
    check_cap(out.len(), bytes.len().saturating_add(2), max_bytes)?;
    out.push(b'"');
    let mut i = 0;
    skip_clean(bytes, &mut i);
    if i < bytes.len() {
      return push_escaped_slow::<true>(out, input, i, max_bytes);
    }
    out.extend_from_slice(bytes);
    out.push(b'"');
  } else if bytes.is_empty() {
    check_cap(out.len(), 2, max_bytes)?;
    out.extend_from_slice(b"\"\"");
  } else {
    check_cap(out.len(), bytes.len(), max_bytes)?;
    let flags = bytes.iter().fold(0u8, |acc, &b| acc | CHAR_CLASS[b as usize]);
    if (flags & 10) != 0 {
      return push_escaped_slow::<false>(out, input, usize::from(flags), max_bytes);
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
fn push_escaped_slow<const JSON: bool>(out: &mut Vec<u8>, input: &str, hit_or_flags: usize, max_bytes: usize) -> Result<(), EncErr> {
  let bytes = input.as_bytes();
  let mut i = if JSON {
    hit_or_flags
  } else {
    let mut hit = 0;
    skip_clean(bytes, &mut hit);
    let first = if (hit_or_flags & 1) != 0 || bytes[hit] < 0x80 || match_utf8_control(bytes, hit, true).is_some() {
      hit
    } else if let Some(rel) = input[hit..].find(|c: char| c.is_whitespace() || matches!(c, '=' | '"' | '\\') || (c.is_control() && c != '\t') || is_control_cp(c as u32, true)) {
      hit + rel
    } else {
      out.extend_from_slice(bytes);
      return Ok(());
    };
    check_cap(out.len(), 1, max_bytes)?;
    out.push(b'"');
    first
  };
  let mut start = 0;
  while i < bytes.len() {
    if (CHAR_CLASS[bytes[i] as usize] & 10) == 0 {
      skip_clean(bytes, &mut i);
      if i >= bytes.len() {
        break;
      }
    }
    let (b, cls) = (bytes[i], CHAR_CLASS[bytes[i] as usize]);
    if (cls & 2) != 0 && (JSON || b != b'\t') {
      check_cap(out.len(), (i - start).saturating_add(8), max_bytes)?;
      out.extend_from_slice(&bytes[start..i]);
      match b {
        b'"' => out.extend_from_slice(b"\\\""),
        b'\\' => out.extend_from_slice(b"\\\\"),
        b'\n' => out.extend_from_slice(b"\\n"),
        b'\r' => out.extend_from_slice(b"\\r"),
        0x08 if JSON => out.extend_from_slice(b"\\b"),
        b'\t' if JSON => out.extend_from_slice(b"\\t"),
        0x0C if JSON => out.extend_from_slice(b"\\f"),
        0x1B if !JSON => out.extend_from_slice(b"\\x1b"),
        _ => {
          if JSON {
            push_u_escape::<false>(out, u16::from(b))
          } else {
            push_u_escape::<true>(out, u16::from(b))
          }
        }
      }
      (i, start) = (i + 1, i + 1);
    } else if (cls & 4) != 0
      && let Some((cp, width)) = match_utf8_control(bytes, i, !JSON)
    {
      check_cap(out.len(), (i - start).saturating_add(9), max_bytes)?;
      out.extend_from_slice(&bytes[start..i]);
      if JSON && cp <= 0x9F {
        push_u_escape::<false>(out, cp);
      } else {
        if JSON {
          out.push(b'\\');
        }
        push_u_escape::<true>(out, cp);
      }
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
fn write_val<const JSON: bool>(out: &mut Vec<u8>, v: &LogValue, max_bytes: usize) -> Result<(), EncErr> {
  match v {
    LogValue::String(s) => return push_str::<JSON>(out, s, max_bytes),
    LogValue::Int(n) => out.extend_from_slice(fmt_i64(*n, &mut [0u8; 21])),
    LogValue::Uint(n) => push_u64(out, *n),
    LogValue::Float(f) => {
      if JSON && !f.is_finite() {
        return Err(EncErr::NonFiniteFloat);
      }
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
          } else if JSON {
            out.extend_from_slice(b".0");
          }
          return Ok(());
        }
      }
      let _ = if f.is_finite() && !(1e-4..1e15).contains(&abs) {
        std::io::Write::write_fmt(out, format_args!("{f:e}"))
      } else {
        let start = out.len();
        let res = std::io::Write::write_fmt(out, format_args!("{f}"));
        if JSON && f.is_finite() && !out[start..].contains(&b'.') {
          out.extend_from_slice(b".0");
        }
        res
      };
    }
    LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    LogValue::Null => out.extend_from_slice(b"null"),
    _ => return write_val_nested::<JSON>(out, v, 0, max_bytes),
  }
  Ok(())
}
#[cold]
fn write_val_nested<const JSON: bool>(out: &mut Vec<u8>, v: &LogValue, depth: usize, max_bytes: usize) -> Result<(), EncErr> {
  let sep = if JSON { &b","[..] } else { b", " };
  match v {
    LogValue::Array(_) | LogValue::Object(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => return Err(EncErr::Depth),
    LogValue::Array(items) => {
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b'[');
      items.iter().enumerate().try_for_each(|(i, x)| {
        if i > 0 {
          out.extend_from_slice(sep);
        }
        write_val_nested::<JSON>(out, x, depth + 1, max_bytes)?;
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
          out.extend_from_slice(sep);
        }
        push_str::<JSON>(out, k, max_bytes)?;
        check_cap(out.len(), 1, max_bytes)?;
        out.push(if JSON { b':' } else { b'=' });
        write_val_nested::<JSON>(out, val, depth + 1, max_bytes)?;
        check_cap(out.len(), 0, max_bytes)
      })?;
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b'}');
    }
    _ => write_val::<JSON>(out, v, max_bytes)?,
  }
  Ok(())
}
#[inline(always)]
fn write_text_body<const JSON: bool>(out: &mut Vec<u8>, msg: &Message, max_bytes: usize) -> Result<(), EncErr> {
  (|| {
    for (i, arg) in msg.args.iter().enumerate() {
      if i > 0 {
        out.push(if JSON { b',' } else { b' ' });
      }
      write_val::<JSON>(out, arg, max_bytes)?;
      if out.len() > max_bytes {
        return Err(EncErr::MaxBytes);
      }
    }
    if JSON {
      out.extend_from_slice(b"],\"bindings\":{");
    }
    let mut first = true;
    msg.bindings.try_for_each_entry(|k, v| {
      if !JSON || !std::mem::replace(&mut first, false) {
        out.push(if JSON { b',' } else { b' ' });
      }
      push_str::<JSON>(out, k, max_bytes)?;
      out.push(if JSON { b':' } else { b'=' });
      write_val::<JSON>(out, v, max_bytes)?;
      if out.len() <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
    })?;
    if JSON {
      out.push(b'}');
    }
    if let Some(ctx) = msg.valid_span_context() {
      if let Some(sn) = msg.span_name.as_deref() {
        out.extend_from_slice(if JSON { b",\"span_name\":" } else { b" span_name=" });
        push_str::<JSON>(out, sn, max_bytes)?;
      }
      let (tid, sid) = (encode_hex_lower(&ctx.trace_id()), encode_hex_lower(&ctx.span_id()));
      [if JSON { &b",\"trace_id\":\""[..] } else { b" trace_id=" }, tid.as_bytes(), if JSON { b"\",\"span_id\":\"" } else { b" span_id=" }, sid.as_bytes()]
        .into_iter()
        .for_each(|s| out.extend_from_slice(s));
      if JSON {
        out.push(b'"');
        if ctx.trace_flags() != 0 {
          out.extend_from_slice(b",\"trace_flags\":");
          push_u64(out, u64::from(ctx.trace_flags()));
        }
      }
    }
    out.extend_from_slice(if JSON { b"}\n" } else { b"\n" });
    check_cap(out.len(), 0, max_bytes)
  })()
  .inspect_err(|_| out.clear())
}
#[inline(always)]
fn push_ts<const JSON: bool>(scratch: &mut EncodeScratch, ts: u64, fmt: TimestampFormat, ansi: bool) {
  let iso_ok = !matches!(fmt, TimestampFormat::EpochMs) && scratch.update_civil_ts(ts);
  let out = &mut scratch.buf;
  if JSON {
    if matches!(fmt, TimestampFormat::EpochMs) || (matches!(fmt, TimestampFormat::Iso8601) && !iso_ok) {
      out.extend_from_slice(b",\"ts\":");
      return push_u64(out, ts);
    }
    out.extend_from_slice(b",\"ts\":\"");
    out.extend_from_slice(if matches!(fmt, TimestampFormat::TimeOnly) { &scratch.last_iso_ansi[15..27] } else { &scratch.last_iso_ansi[4..28] });
    return out.push(b'"');
  }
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
#[inline(always)]
fn push_varint(out: &mut Vec<u8>, mut n: u64) {
  while n >= 0x80 {
    out.push((n as u8) | 0x80);
    n >>= 7;
  }
  out.push(n as u8);
}
#[inline(always)]
fn push_tag_varint(out: &mut Vec<u8>, tag: u8, n: u64) {
  out.push(tag);
  push_varint(out, n);
}
#[inline(always)]
fn push_pc_str(out: &mut Vec<u8>, s: &str, max_bytes: usize) -> Result<(), EncErr> {
  if out.len().saturating_add(s.len()).saturating_add(1) > max_bytes {
    return Err(EncErr::MaxBytes);
  }
  push_varint(out, s.len() as u64);
  out.extend_from_slice(s.as_bytes());
  Ok(())
}
#[inline(always)]
fn push_pc_val(out: &mut Vec<u8>, v: &LogValue, max_bytes: usize) -> Result<(), EncErr> {
  match v {
    LogValue::String(s) => {
      if out.len().saturating_add(s.len()).saturating_add(2) > max_bytes {
        return Err(EncErr::MaxBytes);
      }
      out.push(0);
      return push_pc_str(out, s, max_bytes);
    }
    LogValue::Int(n) => push_tag_varint(out, 1, ((n << 1) ^ (n >> 63)) as u64),
    LogValue::Uint(n) => push_tag_varint(out, 2, *n),
    LogValue::Float(f) => {
      out.push(3);
      out.extend_from_slice(&f.to_le_bytes());
    }
    LogValue::Bool(b) => out.extend_from_slice(&[4, u8::from(*b)]),
    LogValue::Null => out.push(5),
    _ => return push_pc_nested(out, v, 0, max_bytes),
  }
  Ok(())
}
#[cold]
fn push_pc_nested(out: &mut Vec<u8>, v: &LogValue, depth: usize, max_bytes: usize) -> Result<(), EncErr> {
  match v {
    LogValue::Array(_) | LogValue::Object(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => return Err(EncErr::Depth),
    LogValue::Array(items) => {
      push_tag_varint(out, 6, items.len() as u64);
      if out.len() > max_bytes {
        return Err(EncErr::MaxBytes);
      }
      items.iter().try_for_each(|x| {
        push_pc_nested(out, x, depth + 1, max_bytes)?;
        if out.len() <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
      })?;
    }
    LogValue::Object(map) => {
      push_tag_varint(out, 7, map.len() as u64);
      if out.len() > max_bytes {
        return Err(EncErr::MaxBytes);
      }
      map.iter().try_for_each(|(k, val)| {
        push_pc_str(out, k, max_bytes)?;
        push_pc_nested(out, val, depth + 1, max_bytes)?;
        if out.len() <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
      })?;
    }
    _ => push_pc_val(out, v, max_bytes)?,
  }
  Ok(())
}
pub(crate) fn encode_message_postcard_into(out: &mut Vec<u8>, msg: &Message, max_bytes: usize) -> Result<(), EncErr> {
  let base = out.len();
  out.reserve(128.min(max_bytes.saturating_sub(base)));
  (|| {
    push_varint(out, msg.sn);
    push_varint(out, msg.ts);
    push_pc_str(out, &msg.name, max_bytes)?;
    out.extend_from_slice(&[msg.kind as u8, msg.level]);
    push_varint(out, msg.args.len() as u64);
    msg.args.iter().try_for_each(|v| {
      push_pc_val(out, v, max_bytes)?;
      if out.len() <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
    })?;
    push_varint(out, msg.bindings.len() as u64);
    msg.bindings.try_for_each_entry(|k, v| {
      push_pc_str(out, k, max_bytes)?;
      push_pc_val(out, v, max_bytes)?;
      if out.len() <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
    })?;
    if let Some(ctx) = msg.valid_span_context() {
      [&[1u8][..], &ctx.trace_id(), &[1], &ctx.span_id(), &[ctx.trace_flags()]].into_iter().for_each(|s| out.extend_from_slice(s));
      out.push(u8::from(msg.span_name.is_some()));
      if let Some(sn) = msg.span_name.as_deref() {
        push_pc_str(out, sn, max_bytes)?;
      }
    } else {
      out.extend_from_slice(&[0; 4]);
    }
    if out.len() <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
  })()
  .inspect_err(|_| out.truncate(base))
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
        push_ts::<false>(scratch, msg.ts, opts.timestamp_format, opts.ansi);
      }
      let out = &mut scratch.buf;
      out.extend_from_slice((if opts.ansi { ANSI } else { PLAIN })[msg.kind as usize].as_bytes());
      push_str::<false>(out, &msg.name, max_bytes)
        .inspect_err(|_| out.clear())
        .and_then(|()| {
          out.push(b' ');
          write_text_body::<false>(out, msg, max_bytes)
        })
        .map_err(|e| enc_err_msg(e, max_bytes))
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      const TYPE_LVL: [&[u8]; 5] =
        [b",\"type\":\"error\",\"level\":", b",\"type\":\"warn\",\"level\":", b",\"type\":\"info\",\"level\":", b",\"type\":\"debug\",\"level\":", b",\"type\":\"trace\",\"level\":"];
      scratch.buf.reserve(256.min(max_bytes));
      scratch.buf.extend_from_slice(b"{\"sn\":");
      push_u64(&mut scratch.buf, msg.sn);
      if opts.timestamps {
        push_ts::<true>(scratch, msg.ts, opts.timestamp_format, false);
      }
      let out = &mut scratch.buf;
      out.extend_from_slice(b",\"name\":");
      push_str::<true>(out, &msg.name, max_bytes)
        .inspect_err(|_| out.clear())
        .and_then(|()| {
          out.extend_from_slice(TYPE_LVL[msg.kind as usize]);
          push_u64(out, u64::from(msg.level));
          out.extend_from_slice(b",\"args\":[");
          write_text_body::<true>(out, msg, max_bytes)
        })
        .map_err(|e| enc_err_msg(e, max_bytes))
    }
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => {
      let out = &mut scratch.buf;
      check_cap(0, 4, max_bytes).map_err(|e| enc_err_msg(e, max_bytes))?;
      out.reserve(132.min(max_bytes));
      out.extend_from_slice(&[0u8; 4]);
      encode_message_postcard_into(out, msg, max_bytes)
        .map_err(|e| enc_err_msg(e, max_bytes))
        .and_then(|()| u32::try_from(out.len() - 4).map_err(|_| "postcard frame > u32".into()))
        .inspect_err(|_| out.clear())
        .map(|len| out[..4].copy_from_slice(&len.to_be_bytes()))
    }
  }
}
pub fn encode_record(opts: FormatOptions, msg: &Message) -> Result<Vec<u8>, String> {
  let mut scratch = EncodeScratch::new(256);
  encode_record_into(opts, msg, &mut scratch).map(|()| scratch.buf)
}
