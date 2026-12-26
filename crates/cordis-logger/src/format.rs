use std::io::Write as _;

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

#[inline]
fn push_u64(buf: &mut Vec<u8>, n: u64) {
  if n < 10 {
    buf.push(b'0' + n as u8);
  } else if n < 100 {
    let idx = (n as usize) * 2;
    buf.extend_from_slice(&DEC_DIGITS_LUT[idx..idx + 2]);
  } else if n < 10_000 {
    let hi = (n / 100) as usize;
    let lo = ((n % 100) as usize) * 2;
    if hi < 10 {
      buf.extend_from_slice(&[b'0' + hi as u8, DEC_DIGITS_LUT[lo], DEC_DIGITS_LUT[lo + 1]]);
    } else {
      let h = hi * 2;
      buf.extend_from_slice(&[DEC_DIGITS_LUT[h], DEC_DIGITS_LUT[h + 1], DEC_DIGITS_LUT[lo], DEC_DIGITS_LUT[lo + 1]]);
    }
  } else {
    let mut tmp = [0u8; 20];
    buf.extend_from_slice(fmt_u64(n, &mut tmp));
  }
}

#[inline]
fn push_i64(buf: &mut Vec<u8>, n: i64) {
  if n >= 0 {
    push_u64(buf, n as u64);
  } else {
    let mut tmp = [0u8; 21];
    buf.extend_from_slice(fmt_i64(n, &mut tmp));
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
      let _ = write!(out, "{f}");
    }
    LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    LogValue::Null => out.extend_from_slice(b"null"),
  }
}

#[derive(Clone, Copy)]
enum TsKind {
  None,
  Iso,
  Time,
  Epoch(usize),
}

#[inline]
fn write_pretty(scratch: &mut EncodeScratch, msg: &Message, timestamps: bool, timestamp_format: TimestampFormat, ansi: bool) {
  let ts_kind = scratch.resolve_ts(timestamps, timestamp_format, msg.ts);
  let out = &mut scratch.buf;
  match ts_kind {
    TsKind::None => {}
    TsKind::Iso => out.extend_from_slice(if ansi { &scratch.last_iso_ansi } else { &scratch.last_iso_plain }),
    TsKind::Time => {
      if ansi {
        out.extend_from_slice(b"\x1b[2m");
        out.extend_from_slice(&scratch.last_iso_plain[11..23]);
        out.extend_from_slice(b"\x1b[0m ");
      } else {
        out.extend_from_slice(&scratch.last_iso_plain[11..23]);
        out.push(b' ');
      }
    }
    TsKind::Epoch(len) => {
      if ansi {
        out.extend_from_slice(b"\x1b[2m");
        out.extend_from_slice(&scratch.last_epoch_ts_buf[..len]);
        out.extend_from_slice(b"\x1b[0m ");
      } else {
        out.extend_from_slice(&scratch.last_epoch_ts_buf[..len]);
        out.push(b' ');
      }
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
  out.push(b'\n');
}

#[cfg(feature = "json")]
mod json_ser {
  use std::io;

  use serde::Serializer as _;

  use super::{HEX_LOWER, TimestampFormat, TsKind, Utf8Control, encode_u_brace, match_utf8_control, push_i64, push_u64, swar_pretty_escape_mask};
  use crate::message::{LogValue, Message};

  const JSON_TYPE_LEVEL: [&[u8]; 5] =
    [b",\"type\":\"error\",\"level\":", b",\"type\":\"warn\",\"level\":", b",\"type\":\"info\",\"level\":", b",\"type\":\"debug\",\"level\":", b",\"type\":\"trace\",\"level\":"];

  #[cold]
  fn non_finite_err() -> String {
    "cannot serialize non-finite float to JSON".into()
  }

  struct SanitizingJsonFormatter;
  impl serde_json::ser::Formatter for SanitizingJsonFormatter {
    #[inline]
    fn write_string_fragment<W: ?Sized + io::Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
      if fragment.is_ascii() {
        return writer.write_all(fragment.as_bytes());
      }
      write_json_utf8_fragment(writer, fragment.as_bytes())
    }
  }

  fn write_json_utf8_fragment<W: ?Sized + io::Write>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
    let (mut start, mut i) = (0usize, 0usize);
    while i < bytes.len() {
      let b = bytes[i];
      if matches!(b, 0xC2 | 0xD8 | 0xE2)
        && let Some((ctrl, width)) = match_utf8_control(bytes, i, false)
      {
        if start < i {
          writer.write_all(&bytes[start..i])?;
        }
        match ctrl {
          Utf8Control::C1(lo) => {
            writer.write_all(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(lo >> 4) as usize], HEX_LOWER[(lo & 0x0F) as usize]])?;
          }
          Utf8Control::Bidi(cp) | Utf8Control::LineSep(cp) => {
            let esc = encode_u_brace(cp);
            writer.write_all(&[b'\\', esc[0], esc[1], esc[2], esc[3], esc[4], esc[5], esc[6], esc[7]])?;
          }
        }
        i += width;
        start = i;
        continue;
      }
      i += 1;
    }
    if start < bytes.len() {
      writer.write_all(&bytes[start..])?;
    }
    Ok(())
  }

  #[inline]
  fn is_clean_json_ascii(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
      if swar_pretty_escape_mask(u64::from_ne_bytes(*chunk)) != 0 {
        return false;
      }
    }
    let mut bad = false;
    for &b in rem {
      bad |= !(0x20..0x7F).contains(&b) || b == b'"' || b == b'\\';
    }
    !bad
  }

  #[inline(never)]
  fn write_json_str_slow(out: &mut Vec<u8>, s: &str) {
    let _ = serde_json::Serializer::with_formatter(&mut *out, SanitizingJsonFormatter).serialize_str(s);
  }

  #[inline]
  fn write_json_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    if is_clean_json_ascii(bytes) {
      out.push(b'"');
      out.extend_from_slice(bytes);
      out.push(b'"');
    } else {
      write_json_str_slow(out, s);
    }
  }

  #[inline]
  fn write_json_val(out: &mut Vec<u8>, v: &LogValue) -> Result<(), ()> {
    match v {
      LogValue::String(s) => write_json_str(out, s),
      LogValue::Int(n) => push_i64(out, *n),
      LogValue::Uint(n) => push_u64(out, *n),
      LogValue::Float(f) => {
        if !f.is_finite() || serde_json::Serializer::new(&mut *out).serialize_f64(*f).is_err() {
          return Err(());
        }
      }
      LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
      LogValue::Null => out.extend_from_slice(b"null"),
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
      TsKind::Iso => {
        out.extend_from_slice(b",\"ts\":\"");
        out.extend_from_slice(&scratch.last_iso_plain[..24]);
        out.push(b'"');
      }
      TsKind::Time => {
        out.extend_from_slice(b",\"ts\":\"");
        out.extend_from_slice(&scratch.last_iso_plain[11..23]);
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
    for (i, v) in msg.args.iter().enumerate() {
      if i > 0 {
        out.push(b',');
      }
      if write_json_val(out, v).is_err() {
        out.truncate(base);
        return Err(non_finite_err());
      }
    }
    out.extend_from_slice(b"],\"bindings\":{");
    let mut first = true;
    let res = msg.bindings.try_for_each_entry(|k, v| {
      if !first {
        out.push(b',');
      }
      first = false;
      write_json_str(out, k);
      out.push(b':');
      write_json_val(out, v)
    });
    if res.is_err() {
      out.truncate(base);
      return Err(non_finite_err());
    }
    out.extend_from_slice(b"}}\n");
    Ok(())
  }
}

struct VecFlavor<'a>(&'a mut Vec<u8>);
impl postcard::ser_flavors::Flavor for VecFlavor<'_> {
  type Output = ();
  #[inline(always)]
  fn try_push(&mut self, data: u8) -> Result<(), postcard::Error> {
    self.0.push(data);
    Ok(())
  }
  #[inline(always)]
  fn try_extend(&mut self, data: &[u8]) -> Result<(), postcard::Error> {
    if data.len() == 1 {
      self.0.push(data[0]);
    } else {
      self.0.extend_from_slice(data);
    }
    Ok(())
  }
  #[inline(always)]
  fn finalize(self) -> Result<Self::Output, postcard::Error> {
    Ok(())
  }
}

#[inline]
fn write_postcard_record(out: &mut Vec<u8>, msg: &Message) -> Result<(), String> {
  let base = out.len();
  out.extend_from_slice(&[0u8; 4]);
  if let Err(err) = postcard::serialize_with_flavor(msg, VecFlavor(out)) {
    out.truncate(base);
    return Err(err.to_string());
  }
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
      Ok(()) => f.take().map(|cb| cb(scratch.as_bytes())),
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
    Some(cb) => cb(scratch.as_bytes()),
    None => Err("encode callback already consumed".into()),
  }
}

#[inline]
fn encode_record_inner(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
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
  encode_record_inner(opts, msg, scratch)
}

pub fn encode_record(opts: FormatOptions, msg: &Message) -> Result<Vec<u8>, String> {
  let mut scratch = EncodeScratch::new(256);
  encode_record_into(opts, msg, &mut scratch)?;
  Ok(scratch.buf)
}
