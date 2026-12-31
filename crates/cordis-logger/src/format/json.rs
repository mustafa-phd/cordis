use std::io::{self, Write as _};
use std::sync::Arc;

use cordis_integrity::codec::DEFAULT_MAX_POSTCARD_DEPTH;
use cordis_integrity::encode_hex_lower_stack;
use serde::Serialize;
use serde::ser::{Error as _, SerializeMap as _};

use super::{EncErr, EncodeScratch, FormatOptions, JsonFormatOptions, JsonLevelFormat, TimestampFormat, check_msg_depth, check_val_depth, enc_err_msg, hex4, match_utf8_control, utf8_width};
use crate::level::LoggerType;
use crate::message::{Bindings, LogValue, Message};
use crate::trace::TraceState;

const LEVEL_LOWER: [&str; 5] = ["error", "warn", "info", "debug", "trace"];
const LEVEL_UPPER: [&str; 5] = ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"];

struct BoundedVecWriter<'a> {
  buf: &'a mut Vec<u8>,
  max_bytes: usize,
  overflow: bool,
}
impl BoundedVecWriter<'_> {
  #[cold]
  #[inline(never)]
  fn fail_overflow(&mut self) -> io::Error {
    self.overflow = true;
    io::Error::new(io::ErrorKind::WriteZero, "max bytes exceeded")
  }
}
impl io::Write for BoundedVecWriter<'_> {
  #[inline(always)]
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    if self.buf.len().saturating_add(data.len()) > self.max_bytes {
      return Err(self.fail_overflow());
    }
    self.buf.extend_from_slice(data);
    Ok(data.len())
  }
  #[inline(always)]
  fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
    self.write(data).map(|_| ())
  }
  #[inline(always)]
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

struct SafeJsonFormatter;
impl serde_json::ser::Formatter for SafeJsonFormatter {
  #[inline(always)]
  fn write_string_fragment<W: ?Sized + io::Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
    let bytes = fragment.as_bytes();
    if !bytes.iter().any(|&b| b >= 0x7F) {
      return writer.write_all(bytes);
    }
    write_string_fragment_non_ascii(writer, bytes)
  }
}

#[cold]
#[inline(never)]
fn write_string_fragment_non_ascii<W: ?Sized + io::Write>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
  let (mut i, mut start) = (0, 0);
  while i < bytes.len() {
    let b = bytes[i];
    let esc_cp = if b == 0x7F {
      Some((0x7Fu16, 1))
    } else if matches!(b, 0xC2 | 0xD8 | 0xE2) {
      match_utf8_control(bytes, i, false)
    } else {
      None
    };
    if let Some((cp, width)) = esc_cp {
      if start < i {
        writer.write_all(&bytes[start..i])?;
      }
      let h = hex4(cp);
      writer.write_all(&[b'\\', b'u', h[0], h[1], h[2], h[3]])?;
      (i, start) = (i + width, i + width);
    } else {
      i += utf8_width(b);
    }
  }
  if start < bytes.len() {
    writer.write_all(&bytes[start..])?;
  }
  Ok(())
}

struct JsonLogValue<'a>(&'a LogValue, usize);
impl Serialize for JsonLogValue<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    match self.0 {
      LogValue::String(s) => ser.serialize_str(s),
      LogValue::Int(n) => ser.serialize_i64(*n),
      LogValue::Uint(n) => ser.serialize_u64(*n),
      LogValue::Float(f) if f.is_finite() => ser.serialize_f64(*f),
      LogValue::Float(_) => Err(S::Error::custom("cannot serialize non-finite float to JSON")),
      LogValue::Bool(b) => ser.serialize_bool(*b),
      LogValue::Null => ser.serialize_unit(),
      LogValue::Array(_) | LogValue::Object(_) if self.1 >= DEFAULT_MAX_POSTCARD_DEPTH => Err(S::Error::custom(enc_err_msg(EncErr::Depth, 0))),
      LogValue::Array(items) => ser.collect_seq(items.iter().map(|v| JsonLogValue(v, self.1 + 1))),
      LogValue::Object(map) => ser.collect_map(map.iter().map(|(k, v)| (k, JsonLogValue(v, self.1 + 1)))),
    }
  }
}

struct JsonArgs<'a>(&'a [LogValue]);
impl Serialize for JsonArgs<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    ser.collect_seq(self.0.iter().map(|v| JsonLogValue(v, 0)))
  }
}

struct JsonBindings<'a>(&'a Bindings);
impl Serialize for JsonBindings<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    let mut map = ser.serialize_map(None)?;
    self.0.try_for_each_entry(|k, v| map.serialize_entry(k, &JsonLogValue(v, 0)))?;
    map.end()
  }
}

#[derive(Serialize)]
#[serde(untagged)]
enum JsonTs<'a> {
  Epoch(u64),
  Ascii(&'a str),
}

struct JsonEnvelope<'a> {
  json: JsonFormatOptions,
  sn: u64,
  ts: Option<JsonTs<'a>>,
  name: &'a str,
  kind: LoggerType,
  level: u8,
  args: &'a [LogValue],
  bindings: &'a Bindings,
  span_name: Option<&'a str>,
  spans: Option<&'a [Arc<str>]>,
  trace_id: Option<&'a str>,
  span_id: Option<&'a str>,
  parent_span_id: Option<&'a str>,
  trace_flags: Option<u8>,
  tracestate: Option<&'a str>,
  code_file_path: Option<&'a str>,
  code_line_number: Option<u32>,
  thread_id: Option<u64>,
  thread_name: Option<&'a str>,
}

impl JsonEnvelope<'_> {
  #[inline]
  fn is_active_envelope_key(&self, key: &str) -> bool {
    let o = &self.json;
    (!o.sn_key.is_empty() && key == o.sn_key)
      || (self.ts.is_some() && !o.timestamp_key.is_empty() && key == o.timestamp_key)
      || (!o.name_key.is_empty() && key == o.name_key)
      || (!o.type_key.is_empty() && key == o.type_key)
      || (!o.level_key.is_empty() && key == o.level_key)
      || (!o.args_key.is_empty() && key == o.args_key)
      || (self.span_name.is_some() && key == "span_name")
      || (self.spans.is_some() && key == "spans")
      || (self.trace_id.is_some() && key == "trace_id")
      || (self.span_id.is_some() && key == "span_id")
      || (self.parent_span_id.is_some() && key == "parent_span_id")
      || (self.trace_flags.is_some() && key == "trace_flags")
      || (self.tracestate.is_some() && key == "tracestate")
      || (self.code_file_path.is_some() && key == "code.file.path")
      || (self.code_line_number.is_some() && key == "code.line.number")
      || (self.thread_id.is_some() && key == "thread.id")
      || (self.thread_name.is_some() && key == "thread.name")
  }
}

impl Serialize for JsonEnvelope<'_> {
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    let mut map = ser.serialize_map(None)?;
    let o = &self.json;
    if !o.sn_key.is_empty() {
      map.serialize_entry(o.sn_key, &self.sn)?;
    }
    if let Some(ts) = &self.ts
      && !o.timestamp_key.is_empty()
    {
      map.serialize_entry(o.timestamp_key, ts)?;
    }
    if !o.name_key.is_empty() {
      map.serialize_entry(o.name_key, self.name)?;
    }
    if !o.type_key.is_empty() {
      map.serialize_entry(o.type_key, &self.kind)?;
    }
    if !o.level_key.is_empty() {
      match o.level_format {
        JsonLevelFormat::Numeric => map.serialize_entry(o.level_key, &self.level)?,
        JsonLevelFormat::Lowercase => map.serialize_entry(o.level_key, LEVEL_LOWER[self.kind as usize])?,
        JsonLevelFormat::Uppercase => map.serialize_entry(o.level_key, LEVEL_UPPER[self.kind as usize])?,
      }
    }
    if !o.args_key.is_empty() {
      map.serialize_entry(o.args_key, &JsonArgs(self.args))?;
    } else {
      self.args.iter().try_for_each(check_val_depth).map_err(|e| S::Error::custom(enc_err_msg(e, 0)))?;
    }
    match o.bindings_key {
      Some(key) if !key.is_empty() => map.serialize_entry(key, &JsonBindings(self.bindings))?,
      Some(_) => self.bindings.try_for_each_entry(|_, v| check_val_depth(v)).map_err(|e| S::Error::custom(enc_err_msg(e, 0)))?,
      None => self
        .bindings
        .try_for_each_entry(|k, v| if self.is_active_envelope_key(k) { check_val_depth(v).map_err(|e| S::Error::custom(enc_err_msg(e, 0))) } else { map.serialize_entry(k, &JsonLogValue(v, 0)) })?,
    }
    if let Some(v) = self.span_name {
      map.serialize_entry("span_name", v)?;
    }
    if let Some(v) = self.spans {
      map.serialize_entry("spans", v)?;
    }
    if let Some(v) = self.trace_id {
      map.serialize_entry("trace_id", v)?;
    }
    if let Some(v) = self.span_id {
      map.serialize_entry("span_id", v)?;
    }
    if let Some(v) = self.parent_span_id {
      map.serialize_entry("parent_span_id", v)?;
    }
    if let Some(v) = self.trace_flags {
      map.serialize_entry("trace_flags", &v)?;
    }
    if let Some(v) = self.tracestate {
      map.serialize_entry("tracestate", v)?;
    }
    if let Some(v) = self.code_file_path {
      map.serialize_entry("code.file.path", v)?;
    }
    if let Some(v) = self.code_line_number {
      map.serialize_entry("code.line.number", &v)?;
    }
    if let Some(v) = self.thread_id {
      map.serialize_entry("thread.id", &v)?;
    }
    if let Some(v) = self.thread_name {
      map.serialize_entry("thread.name", v)?;
    }
    map.end()
  }
}

pub(super) fn encode_json_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  if opts.json != JsonFormatOptions::CORDIS && opts.json != JsonFormatOptions::GCP {
    opts.json.validate().map_err(str::to_owned)?;
  }
  let max_bytes = scratch.max_bytes;
  let iso_ok = opts.timestamps && !matches!(opts.timestamp_format, TimestampFormat::EpochMs) && scratch.update_civil_ts(msg.ts);
  let ts = opts.timestamps.then(|| {
    if matches!(opts.timestamp_format, TimestampFormat::EpochMs) || (matches!(opts.timestamp_format, TimestampFormat::Iso8601) && !iso_ok) {
      JsonTs::Epoch(msg.ts)
    } else {
      let slice = if matches!(opts.timestamp_format, TimestampFormat::TimeOnly) { &scratch.last_iso_ansi[15..27] } else { &scratch.last_iso_ansi[4..28] };
      JsonTs::Ascii(std::str::from_utf8(slice).unwrap_or(""))
    }
  });
  let (tid_buf, sid_buf, pid_buf);
  let (span_name, spans, trace_id, span_id, parent_span_id, trace_flags, tracestate) = match msg.valid_span_context() {
    Some(ctx) => {
      tid_buf = encode_hex_lower_stack::<16, 32>(&ctx.trace_id());
      sid_buf = encode_hex_lower_stack::<8, 16>(&ctx.span_id());
      let parent_span_id = match ctx.parent_span_id() {
        Some(pid) => {
          pid_buf = encode_hex_lower_stack::<8, 16>(&pid);
          std::str::from_utf8(&pid_buf).ok()
        }
        None => None,
      };
      let spans = opts.span_list.then(|| msg.span_names()).filter(|s| !s.is_empty());
      let tracestate = msg.tracestate.as_deref().filter(|ts| !ts.is_empty()).map(TraceState::as_str);
      (msg.span_name.as_deref(), spans, std::str::from_utf8(&tid_buf).ok(), std::str::from_utf8(&sid_buf).ok(), parent_span_id, (ctx.trace_flags() != 0).then_some(ctx.trace_flags()), tracestate)
    }
    None => (None, None, None, None, None, None, None),
  };
  let code_file_path = opts.file.then_some(msg.file.as_deref()).flatten();
  let code_line_number = opts.line_number.then_some(msg.line).flatten();
  let thread_id = opts.thread_ids.then(|| msg.thread_id()).flatten();
  let thread_name = opts.thread_names.then(|| msg.thread_name()).flatten();
  let env = JsonEnvelope {
    json: opts.json,
    sn: msg.sn,
    ts,
    name: &msg.name,
    kind: msg.kind,
    level: msg.level,
    args: &msg.args,
    bindings: &msg.bindings,
    span_name,
    spans,
    trace_id,
    span_id,
    parent_span_id,
    trace_flags,
    tracestate,
    code_file_path,
    code_line_number,
    thread_id,
    thread_name,
  };
  scratch.buf.reserve(256.min(max_bytes));
  let mut writer = BoundedVecWriter { buf: &mut scratch.buf, max_bytes, overflow: false };
  let mut ser = serde_json::Serializer::with_formatter(&mut writer, SafeJsonFormatter);
  let res = env.serialize(&mut ser).map_err(|e| e.to_string()).and_then(|()| writer.write_all(b"\n").map_err(|e| e.to_string()));
  let overflow = writer.overflow;
  if let Err(err) = res {
    scratch.buf.clear();
    if overflow {
      check_msg_depth(msg).map_err(|e| enc_err_msg(e, max_bytes))?;
      return Err(enc_err_msg(EncErr::MaxBytes, max_bytes));
    }
    return Err(err);
  }
  Ok(())
}
