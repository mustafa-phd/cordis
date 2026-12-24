use std::fmt;

use serde::{Deserialize, Serialize};

#[cfg(feature = "json")]
use crate::level::LoggerType;
#[cfg(feature = "json")]
use crate::message::Bindings;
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

fn is_bidi_char(c: char) -> bool {
  matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}
fn is_pretty_unsafe_char(c: char) -> bool {
  (c.is_control() && c != '\t') || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}') || is_bidi_char(c)
}
fn is_pretty_quote_trigger(c: char) -> bool {
  c.is_whitespace() || matches!(c, '=' | '"' | '\\') || is_pretty_unsafe_char(c)
}
fn write_escaped_char(out: &mut impl fmt::Write, ch: char) {
  let _ = match ch {
    '"' => out.write_str("\\\""),
    '\\' => out.write_str("\\\\"),
    '\n' => out.write_str("\\n"),
    '\r' => out.write_str("\\r"),
    '\x1b' => out.write_str("\\x1b"),
    c => write!(out, "\\u{{{:04x}}}", c as u32),
  };
}
fn push_sanitized(out: &mut impl fmt::Write, input: &str) {
  let Some(first) = input.find(is_pretty_quote_trigger) else {
    let _ = out.write_str(if input.is_empty() { "\"\"" } else { input });
    return;
  };
  let _ = out.write_char('"');
  let _ = out.write_str(&input[..first]);
  let tail = &input[first..];
  let mut start = 0;
  for (i, ch) in tail.char_indices() {
    if matches!(ch, '"' | '\\') || is_pretty_unsafe_char(ch) {
      let _ = out.write_str(&tail[start..i]);
      write_escaped_char(out, ch);
      start = i + ch.len_utf8();
    }
  }
  let _ = out.write_str(&tail[start..]);
  let _ = out.write_char('"');
}

#[cfg(feature = "json")]
fn escape_bidi(s: &str) -> std::borrow::Cow<'_, str> {
  if s.is_ascii() || !s.chars().any(is_bidi_char) {
    return std::borrow::Cow::Borrowed(s);
  }
  let mut out = String::with_capacity(s.len() + 8);
  let mut start = 0;
  for (i, ch) in s.char_indices().filter(|&(_, c)| is_bidi_char(c)) {
    out.push_str(&s[start..i]);
    let _ = fmt::Write::write_fmt(&mut out, format_args!("\\u{{{:04x}}}", ch as u32));
    start = i + ch.len_utf8();
  }
  out.push_str(&s[start..]);
  std::borrow::Cow::Owned(out)
}
#[cfg(feature = "json")]
fn ser_bidi_str<S: serde::Serializer>(s: &str, ser: S) -> Result<S::Ok, S::Error> {
  ser.serialize_str(&escape_bidi(s))
}
#[cfg(feature = "json")]
struct BidiVal<'a>(&'a LogValue);
#[cfg(feature = "json")]
impl Serialize for BidiVal<'_> {
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    match self.0 {
      LogValue::String(s) => ser_bidi_str(s, ser),
      LogValue::Int(v) => ser.serialize_i64(*v),
      LogValue::Uint(v) => ser.serialize_u64(*v),
      LogValue::Float(v) => ser.serialize_f64(*v),
      LogValue::Bool(v) => ser.serialize_bool(*v),
      LogValue::Null => ser.serialize_unit(),
    }
  }
}
#[cfg(feature = "json")]
fn ser_bidi_args<S: serde::Serializer>(args: &[LogValue], ser: S) -> Result<S::Ok, S::Error> {
  use serde::ser::SerializeSeq as _;
  let mut seq = ser.serialize_seq(Some(args.len()))?;
  for v in args {
    seq.serialize_element(&BidiVal(v))?;
  }
  seq.end()
}
#[cfg(feature = "json")]
fn ser_bidi_bindings<S: serde::Serializer>(bindings: &Bindings, ser: S) -> Result<S::Ok, S::Error> {
  use serde::ser::SerializeMap as _;
  let mut map = ser.serialize_map(Some(bindings.len()))?;
  for (k, v) in bindings.iter() {
    map.serialize_entry(&escape_bidi(k), &BidiVal(v))?;
  }
  map.end()
}
#[cfg(feature = "json")]
#[derive(Serialize)]
struct JsonMessage<'a> {
  sn: u64,
  ts: u64,
  #[serde(serialize_with = "ser_bidi_str")]
  name: &'a str,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  #[serde(serialize_with = "ser_bidi_args")]
  args: &'a [LogValue],
  #[serde(serialize_with = "ser_bidi_bindings")]
  bindings: &'a Bindings,
}

fn write_val(out: &mut impl fmt::Write, v: &LogValue) {
  match v {
    LogValue::String(s) => push_sanitized(out, s),
    other => {
      let _ = write!(out, "{other}");
    }
  }
}
fn write_pretty(out: &mut impl fmt::Write, msg: &Message, timestamps: bool, ansi: bool) {
  if timestamps {
    let day_ms = (msg.ts % 86_400_000) as u32;
    let (secs, ms) = (day_ms / 1_000, day_ms % 1_000);
    let (h, m, s) = (secs / 3_600, (secs % 3_600) / 60, secs % 60);
    let _ = if ansi { write!(out, "\x1b[2m{h:02}:{m:02}:{s:02}.{ms:03}\x1b[0m ") } else { write!(out, "{h:02}:{m:02}:{s:02}.{ms:03} ") };
  }
  let _ = out.write_str(msg.kind.pretty_badge(ansi));
  push_sanitized(out, &msg.name);
  let _ = out.write_char(' ');
  for (i, arg) in msg.args.iter().enumerate() {
    if i > 0 {
      let _ = out.write_char(' ');
    }
    write_val(out, arg);
  }
  for (k, v) in msg.bindings.iter() {
    let _ = out.write_char(' ');
    push_sanitized(out, k);
    let _ = out.write_char('=');
    write_val(out, v);
  }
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
      if msg.args.iter().chain(msg.bindings.iter().map(|(_, v)| v)).any(|v| matches!(v, LogValue::Float(f) if !f.is_finite())) {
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

#[cfg(feature = "json")]
struct C1EscapeFormatter;
#[cfg(feature = "json")]
impl serde_json::ser::Formatter for C1EscapeFormatter {
  fn write_string_fragment<W: ?Sized + std::io::Write>(&mut self, writer: &mut W, fragment: &str) -> std::io::Result<()> {
    if fragment.is_ascii() {
      return writer.write_all(fragment.as_bytes());
    }
    let bytes = fragment.as_bytes();
    let mut start = 0;
    for (i, ch) in fragment.char_indices() {
      if matches!(ch, '\u{0080}'..='\u{009F}') {
        if start < i {
          writer.write_all(&bytes[start..i])?;
        }
        write!(writer, "\\u00{:02x}", ch as u32)?;
        start = i + ch.len_utf8();
      }
    }
    if start < bytes.len() {
      writer.write_all(&bytes[start..])?;
    }
    Ok(())
  }
}

pub(crate) fn encode_validated_record_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  scratch.buf.clear();
  match opts.format {
    OutputFormat::Pretty => {
      write_pretty(&mut Utf8Buf(&mut scratch.buf), msg, opts.timestamps, opts.ansi);
      scratch.buf.push(b'\n');
    }
    #[cfg(feature = "json")]
    OutputFormat::Json => {
      let wire = JsonMessage { sn: msg.sn, ts: msg.ts, name: &msg.name, kind: msg.kind, level: msg.level, args: &msg.args, bindings: &msg.bindings };
      let mut ser = serde_json::Serializer::with_formatter(&mut scratch.buf, C1EscapeFormatter);
      wire.serialize(&mut ser).map_err(|e| {
        scratch.buf.clear();
        e.to_string()
      })?;
      scratch.buf.push(b'\n');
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
