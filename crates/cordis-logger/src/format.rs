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
const fn swar_has_byte(w: u64, b: u8) -> u64 {
  let x = w ^ (b as u64 * SWAR_LO);
  x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}
const fn swar_escape_mask(w: u64) -> u64 {
  (w | w.wrapping_sub(0x20 * SWAR_LO) | w.wrapping_add(SWAR_LO) | swar_has_byte(w, b'"') | swar_has_byte(w, b'\\')) & SWAR_HI
}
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
pub(crate) fn format_ymd(days: i64) -> Option<[u8; 10]> {
  let (y, m, d) = cordis_core::civil_from_days(days);
  if !(0..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
    return None;
  }
  let (yh, yl, mi, di) = (((y / 100) as usize) * 2, ((y % 100) as usize) * 2, (m as usize) * 2, (d as usize) * 2);
  let l = &DEC_DIGITS_LUT;
  Some([l[yh], l[yh + 1], l[yl], l[yl + 1], b'-', l[mi], l[mi + 1], b'-', l[di], l[di + 1]])
}
fn push_u64(buf: &mut Vec<u8>, n: u64) {
  buf.extend_from_slice(fmt_u64(n, &mut [0u8; 20]));
}
fn push_i64(buf: &mut Vec<u8>, n: i64) {
  buf.extend_from_slice(fmt_i64(n, &mut [0u8; 21]));
}
#[cold]
fn depth_exceeded_err() -> String {
  format!("log value nesting depth exceeds maximum of {DEFAULT_MAX_POSTCARD_DEPTH}")
}
fn encode_u_brace(c: u16) -> [u8; 8] {
  [b'\\', b'u', b'{', HEX_LOWER[((c >> 12) & 0xF) as usize], HEX_LOWER[((c >> 8) & 0xF) as usize], HEX_LOWER[((c >> 4) & 0xF) as usize], HEX_LOWER[(c & 0xF) as usize], b'}']
}
const fn classify_control_cp(cp: u32, line_sep: bool) -> Option<u16> {
  match cp {
    0x0080..=0x009F | 0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => Some(cp as u16),
    0x2028..=0x2029 if line_sep => Some(cp as u16),
    _ => None,
  }
}
fn match_utf8_control(bytes: &[u8], i: usize, line_sep: bool) -> Option<(u16, usize)> {
  let (cp, width) = match bytes[i] {
    0xC2 if i + 1 < bytes.len() => (u32::from(bytes[i + 1]), 2),
    0xD8 if i + 1 < bytes.len() => (0x0600 | u32::from(bytes[i + 1] & 0x3F), 2),
    0xE2 if i + 2 < bytes.len() => (0x2000 | (u32::from(bytes[i + 1] & 0x3F) << 6) | u32::from(bytes[i + 2] & 0x3F), 3),
    _ => return None,
  };
  classify_control_cp(cp, line_sep).map(|c| (c, width))
}

#[inline]
fn push_str<const JSON: bool>(out: &mut Vec<u8>, input: &str) {
  let bytes = input.as_bytes();
  if JSON {
    out.push(b'"');
    let mut i = 0usize;
    swar_skip_clean(bytes, &mut i);
    while i < bytes.len() && (CHAR_CLASS[bytes[i] as usize] & 10) == 0 {
      i += 1;
    }
    if i == bytes.len() {
      out.extend_from_slice(bytes);
      out.push(b'"');
    } else {
      push_escaped_slow::<true>(out, input, i);
    }
  } else if bytes.is_empty() {
    out.extend_from_slice(b"\"\"");
  } else {
    let flags = bytes.iter().fold(0u8, |acc, &b| acc | CHAR_CLASS[b as usize]);
    if (flags & 10) != 0 {
      push_escaped_slow::<false>(out, input, usize::from(flags));
    } else if (flags & 1) != 0 {
      out.push(b'"');
      out.extend_from_slice(bytes);
      out.push(b'"');
    } else {
      out.extend_from_slice(bytes);
    }
  }
}

fn push_u00(out: &mut Vec<u8>, c: u8) {
  out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX_LOWER[(c >> 4) as usize], HEX_LOWER[(c & 0xF) as usize]]);
}

#[inline(never)]
fn push_escaped_slow<const JSON: bool>(out: &mut Vec<u8>, input: &str, hit_or_flags: usize) {
  let bytes = input.as_bytes();
  let mut i = if JSON {
    hit_or_flags
  } else {
    let hit = bytes.iter().position(|&b| (CHAR_CLASS[b as usize] & 10) != 0).unwrap_or(0);
    let first = if (hit_or_flags & 1) != 0 || bytes[hit] < 0x80 || match_utf8_control(bytes, hit, true).is_some() {
      hit
    } else if let Some(rel) = input[hit..].find(|c: char| c.is_whitespace() || matches!(c, '=' | '"' | '\\') || (c.is_control() && c != '\t') || classify_control_cp(c as u32, true).is_some()) {
      hit + rel
    } else {
      return out.extend_from_slice(bytes);
    };
    out.push(b'"');
    first
  };
  let mut start = 0usize;
  while i < bytes.len() {
    swar_skip_clean(bytes, &mut i);
    if i >= bytes.len() {
      break;
    }
    let (b, cls) = (bytes[i], CHAR_CLASS[bytes[i] as usize]);
    if (cls & 2) != 0 && (JSON || b != b'\t') {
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
        c if JSON => push_u00(out, c),
        c => out.extend_from_slice(&encode_u_brace(u16::from(c))),
      }
      i += 1;
      start = i;
    } else if (cls & 4) != 0
      && let Some((cp, width)) = match_utf8_control(bytes, i, !JSON)
    {
      out.extend_from_slice(&bytes[start..i]);
      if JSON && cp <= 0x9F {
        push_u00(out, cp as u8);
      } else {
        if JSON {
          out.push(b'\\');
        }
        out.extend_from_slice(&encode_u_brace(cp));
      }
      i += width;
      start = i;
    } else {
      i += 1 + usize::from(b >= 0xC0) + usize::from(b >= 0xE0) + usize::from(b >= 0xF0);
    }
  }
  out.extend_from_slice(&bytes[start..]);
  out.push(b'"');
}
#[cold]
#[inline(never)]
fn write_val_nested<const JSON: bool>(out: &mut Vec<u8>, v: &LogValue, depth: usize) -> Result<(), String> {
  if depth >= DEFAULT_MAX_POSTCARD_DEPTH {
    return Err(depth_exceeded_err());
  }
  let (sep, kv) = if JSON { (&b","[..], b':') } else { (&b", "[..], b'=') };
  match v {
    LogValue::Array(items) => {
      out.push(b'[');
      items.iter().enumerate().try_for_each(|(i, item)| {
        if i > 0 {
          out.extend_from_slice(sep);
        }
        write_val::<JSON>(out, item, depth + 1)
      })?;
      out.push(b']');
    }
    LogValue::Object(map) => {
      out.push(b'{');
      map.iter().enumerate().try_for_each(|(i, (k, val))| {
        if i > 0 {
          out.extend_from_slice(sep);
        }
        push_str::<JSON>(out, k);
        out.push(kv);
        write_val::<JSON>(out, val, depth + 1)
      })?;
      out.push(b'}');
    }
    _ => write_val::<JSON>(out, v, depth)?,
  }
  Ok(())
}
#[inline(always)]
fn write_val<const JSON: bool>(out: &mut Vec<u8>, v: &LogValue, depth: usize) -> Result<(), String> {
  match v {
    LogValue::String(s) => push_str::<JSON>(out, s),
    LogValue::Int(n) => push_i64(out, *n),
    LogValue::Uint(n) => push_u64(out, *n),
    LogValue::Float(f) => {
      if JSON && !f.is_finite() {
        return Err("cannot serialize non-finite float to JSON".into());
      }
      let abs = f.abs();
      let is_int = !JSON && f.is_finite() && f.fract() == 0.0 && abs < 9_007_199_254_740_992.0;
      if is_int {
        if *f == 0.0 && f.is_sign_negative() {
          out.extend_from_slice(b"-0");
        } else {
          push_i64(out, *f as i64);
        }
        return Ok(());
      }
      #[cfg(feature = "json")]
      if f.is_finite() && (JSON || (1e-4..1e15).contains(&abs)) {
        serde::Serializer::serialize_f64(&mut serde_json::Serializer::new(&mut *out), *f).map_err(|e| e.to_string())?;
        return Ok(());
      }
      let _ = std::io::Write::write_fmt(out, format_args!("{f}"));
    }
    LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    LogValue::Null => out.extend_from_slice(b"null"),
    LogValue::Array(_) | LogValue::Object(_) => return write_val_nested::<JSON>(out, v, depth),
  }
  Ok(())
}

#[inline(always)]
fn write_text_body<const JSON: bool>(out: &mut Vec<u8>, msg: &Message, base: usize) -> Result<(), String> {
  let res = msg
    .args
    .iter()
    .enumerate()
    .try_for_each(|(i, arg)| {
      if i > 0 {
        out.push(if JSON { b',' } else { b' ' });
      }
      write_val::<JSON>(out, arg, 0)
    })
    .and_then(|()| {
      if JSON {
        out.extend_from_slice(b"],\"bindings\":{");
      }
      let mut first = true;
      msg.bindings.try_for_each_entry(|k, v| {
        if !JSON || !std::mem::replace(&mut first, false) {
          out.push(if JSON { b',' } else { b' ' });
        }
        push_str::<JSON>(out, k);
        out.push(if JSON { b':' } else { b'=' });
        write_val::<JSON>(out, v, 0)
      })
    });
  if let Err(err) = res {
    out.truncate(base);
    return Err(err);
  }
  if JSON {
    out.push(b'}');
  }
  if let Some(ctx) = msg.valid_span_context() {
    if let Some(sn) = msg.span_name.as_deref() {
      out.extend_from_slice(if JSON { b",\"span_name\":" } else { b" span_name=" });
      push_str::<JSON>(out, sn);
    }
    let (tid, sid) = (encode_hex_lower(&ctx.trace_id()), encode_hex_lower(&ctx.span_id()));
    for s in [if JSON { &b",\"trace_id\":\""[..] } else { b" trace_id=" }, tid.as_bytes(), if JSON { b"\",\"span_id\":\"" } else { b" span_id=" }, sid.as_bytes()] {
      out.extend_from_slice(s);
    }
    if JSON {
      out.push(b'"');
      if ctx.trace_flags() != 0 {
        out.extend_from_slice(b",\"trace_flags\":");
        push_u64(out, u64::from(ctx.trace_flags()));
      }
    }
  }
  out.extend_from_slice(if JSON { b"}\n" } else { b"\n" });
  Ok(())
}

#[inline(always)]
fn push_ts<const JSON: bool>(scratch: &mut EncodeScratch, ts: u64, fmt: TimestampFormat, ansi: bool) {
  let iso_ok = !matches!(fmt, TimestampFormat::EpochMs) && scratch.update_civil_ts(ts);
  let out = &mut scratch.buf;
  if !JSON && ansi && matches!(fmt, TimestampFormat::Iso8601) && iso_ok {
    return out.extend_from_slice(&scratch.last_iso_ansi);
  }
  let mut eb = [0u8; 20];
  let (slice, quoted) = match fmt {
    TimestampFormat::Iso8601 if iso_ok => (&scratch.last_iso_ansi[4..28], true),
    TimestampFormat::TimeOnly => (&scratch.last_iso_ansi[15..27], true),
    _ => (fmt_u64(ts, &mut eb), false),
  };
  let (pre, post): (&[u8], &[u8]) = if JSON {
    if quoted { (b",\"ts\":\"", b"\"") } else { (b",\"ts\":", b"") }
  } else if ansi {
    (b"\x1b[2m", b"\x1b[0m ")
  } else {
    (b"", b" ")
  };
  for s in [pre, slice, post] {
    out.extend_from_slice(s);
  }
}

#[inline(never)]
fn write_pretty(scratch: &mut EncodeScratch, msg: &Message, timestamps: bool, fmt: TimestampFormat, ansi: bool) -> Result<(), String> {
  let base = scratch.buf.len();
  if timestamps {
    push_ts::<false>(scratch, msg.ts, fmt, ansi);
  }
  let out = &mut scratch.buf;
  out.extend_from_slice(msg.kind.pretty_badge(ansi).as_bytes());
  push_str::<false>(out, &msg.name);
  out.push(b' ');
  write_text_body::<false>(out, msg, base)
}

#[cfg(feature = "json")]
#[inline]
fn write_json(scratch: &mut EncodeScratch, msg: &Message, timestamps: bool, fmt: TimestampFormat) -> Result<(), String> {
  let base = scratch.buf.len();
  scratch.buf.reserve(256);
  scratch.buf.extend_from_slice(b"{\"sn\":");
  push_u64(&mut scratch.buf, msg.sn);
  if timestamps {
    push_ts::<true>(scratch, msg.ts, fmt, false);
  }
  let out = &mut scratch.buf;
  out.extend_from_slice(b",\"name\":");
  push_str::<true>(out, &msg.name);
  for s in [&b",\"type\":\""[..], msg.kind.as_str().as_bytes(), b"\",\"level\":"] {
    out.extend_from_slice(s);
  }
  push_u64(out, u64::from(msg.level));
  out.extend_from_slice(b",\"args\":[");
  write_text_body::<true>(out, msg, base)
}

fn push_varint(out: &mut Vec<u8>, mut n: u64) {
  while n >= 0x80 {
    out.push((n as u8) | 0x80);
    n >>= 7;
  }
  out.push(n as u8);
}
fn push_pc_str(out: &mut Vec<u8>, s: &str) {
  push_varint(out, s.len() as u64);
  out.extend_from_slice(s.as_bytes());
}
fn push_pc_tagged(out: &mut Vec<u8>, tag: u8, n: u64) {
  out.push(tag);
  push_varint(out, n);
}
#[cold]
#[inline(never)]
fn push_pc_nested(out: &mut Vec<u8>, v: &LogValue, depth: usize) -> Result<(), ()> {
  if depth >= DEFAULT_MAX_POSTCARD_DEPTH {
    return Err(());
  }
  match v {
    LogValue::Array(items) => {
      push_pc_tagged(out, 6, items.len() as u64);
      items.iter().try_for_each(|item| push_pc_val(out, item, depth + 1))
    }
    LogValue::Object(map) => {
      push_pc_tagged(out, 7, map.len() as u64);
      map.iter().try_for_each(|(k, val)| {
        push_pc_str(out, k);
        push_pc_val(out, val, depth + 1)
      })
    }
    _ => push_pc_val(out, v, depth),
  }
}
#[inline(always)]
fn push_pc_val(out: &mut Vec<u8>, v: &LogValue, depth: usize) -> Result<(), ()> {
  match v {
    LogValue::String(s) => {
      out.push(0);
      push_pc_str(out, s);
    }
    LogValue::Int(n) => push_pc_tagged(out, 1, ((n << 1) ^ (n >> 63)) as u64),
    LogValue::Uint(n) => push_pc_tagged(out, 2, *n),
    LogValue::Float(f) => {
      out.push(3);
      out.extend_from_slice(&f.to_le_bytes());
    }
    LogValue::Bool(b) => out.extend_from_slice(&[4, u8::from(*b)]),
    LogValue::Null => out.push(5),
    LogValue::Array(_) | LogValue::Object(_) => return push_pc_nested(out, v, depth),
  }
  Ok(())
}

pub(crate) fn encode_message_postcard_into(out: &mut Vec<u8>, msg: &Message) -> Result<(), ()> {
  let base = out.len();
  out.reserve(128);
  push_varint(out, msg.sn);
  push_varint(out, msg.ts);
  push_pc_str(out, &msg.name);
  out.extend_from_slice(&[msg.kind as u8, msg.level]);
  push_varint(out, msg.args.len() as u64);
  if msg
    .args
    .iter()
    .try_for_each(|v| push_pc_val(out, v, 0))
    .and_then(|()| {
      push_varint(out, msg.bindings.len() as u64);
      msg.bindings.try_for_each_entry(|k, v| {
        push_pc_str(out, k);
        push_pc_val(out, v, 0)
      })
    })
    .is_err()
  {
    out.truncate(base);
    return Err(());
  }
  if let Some(ctx) = msg.valid_span_context() {
    for s in [&[1u8][..], &ctx.trace_id(), &[1], &ctx.span_id(), &[ctx.trace_flags()]] {
      out.extend_from_slice(s);
    }
    if let Some(sn) = msg.span_name.as_deref() {
      out.push(1);
      push_pc_str(out, sn);
    } else {
      out.push(0);
    }
  } else {
    out.extend_from_slice(&[0; 4]);
  }
  Ok(())
}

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
}
impl Default for EncodeScratch {
  fn default() -> Self {
    Self::new_const()
  }
}
impl EncodeScratch {
  const fn new_const() -> Self {
    Self { buf: Vec::new(), last_day: u64::MAX, last_day_valid: false, last_sec_start: 0, last_ts: u64::MAX, last_iso_ansi: *b"\x1b[2m1970-01-01T00:00:00.000Z\x1b[0m " }
  }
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
  thread_local! {
    static ENCODE_SCRATCH: std::cell::RefCell<EncodeScratch> = const { std::cell::RefCell::new(EncodeScratch::new_const()) };
  }
  let mut f = Some(f);
  let mut run = |s: &mut EncodeScratch| encode_record_into(opts, msg, s).and_then(|()| f.take().ok_or_else(|| "encode callback already consumed".into()).and_then(|cb| cb(s.as_bytes())));
  if let Ok(Some(r)) = ENCODE_SCRATCH.try_with(|c| {
    let mut s = c.try_borrow_mut().ok()?;
    let r = run(&mut s);
    s.maybe_shrink(64 * 1024);
    Some(r)
  }) {
    return r;
  }
  run(&mut EncodeScratch::new(256))
}
pub fn encode_record_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  scratch.buf.clear();
  match opts.format {
    OutputFormat::Pretty => write_pretty(scratch, msg, opts.timestamps, opts.timestamp_format, opts.ansi),
    #[cfg(feature = "json")]
    OutputFormat::Json => write_json(scratch, msg, opts.timestamps, opts.timestamp_format),
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => write_postcard_record(&mut scratch.buf, msg),
  }
}
pub fn encode_record(opts: FormatOptions, msg: &Message) -> Result<Vec<u8>, String> {
  let mut scratch = EncodeScratch::new(256);
  encode_record_into(opts, msg, &mut scratch)?;
  Ok(scratch.buf)
}
