use std::io::{self, Write as _};
use std::sync::Arc;

use cordis_integrity::encode_hex_lower_stack;
use serde::Serialize;
use serde::ser::{Error as _, SerializeMap as _};

use super::{EncErr, EncodeScratch, FormatOptions, TimestampFormat, check_msg_depth, enc_err_msg, hex4, match_utf8_control, utf8_width};
use crate::level::LoggerType;
use crate::message::{Bindings, LogValue, Message};
use crate::trace::TraceState;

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

struct JsonLogValue<'a>(&'a LogValue);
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
      LogValue::Array(items) => ser.collect_seq(items.iter().map(JsonLogValue)),
      LogValue::Object(map) => ser.collect_map(map.iter().map(|(k, v)| (k, JsonLogValue(v)))),
    }
  }
}

fn ser_json_args<S: serde::Serializer>(args: &&[LogValue], ser: S) -> Result<S::Ok, S::Error> {
  ser.collect_seq(args.iter().map(JsonLogValue))
}

fn ser_json_bindings<S: serde::Serializer>(bindings: &&Bindings, ser: S) -> Result<S::Ok, S::Error> {
  let mut map = ser.serialize_map(None)?;
  bindings.try_for_each_entry(|k, v| map.serialize_entry(k, &JsonLogValue(v)))?;
  map.end()
}

#[derive(Serialize)]
#[serde(untagged)]
enum JsonTs<'a> {
  Epoch(u64),
  Ascii(&'a str),
}

#[derive(Serialize)]
struct JsonEnvelope<'a> {
  sn: u64,
  #[serde(skip_serializing_if = "Option::is_none")]
  ts: Option<JsonTs<'a>>,
  name: &'a str,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  #[serde(serialize_with = "ser_json_args")]
  args: &'a [LogValue],
  #[serde(serialize_with = "ser_json_bindings")]
  bindings: &'a Bindings,
  #[serde(skip_serializing_if = "Option::is_none")]
  span_name: Option<&'a str>,
  #[serde(skip_serializing_if = "Option::is_none")]
  spans: Option<&'a [Arc<str>]>,
  #[serde(skip_serializing_if = "Option::is_none")]
  trace_id: Option<&'a str>,
  #[serde(skip_serializing_if = "Option::is_none")]
  span_id: Option<&'a str>,
  #[serde(skip_serializing_if = "Option::is_none")]
  parent_span_id: Option<&'a str>,
  #[serde(skip_serializing_if = "Option::is_none")]
  trace_flags: Option<u8>,
  #[serde(skip_serializing_if = "Option::is_none")]
  tracestate: Option<&'a str>,
  #[serde(rename = "code.file.path", skip_serializing_if = "Option::is_none")]
  code_file_path: Option<&'a str>,
  #[serde(rename = "code.line.number", skip_serializing_if = "Option::is_none")]
  code_line_number: Option<u32>,
  #[serde(rename = "thread.id", skip_serializing_if = "Option::is_none")]
  thread_id: Option<u64>,
  #[serde(rename = "thread.name", skip_serializing_if = "Option::is_none")]
  thread_name: Option<&'a str>,
}

pub(super) fn encode_json_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  let max_bytes = scratch.max_bytes;
  check_msg_depth(msg).map_err(|e| enc_err_msg(e, max_bytes))?;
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
    return Err(if overflow { enc_err_msg(EncErr::MaxBytes, max_bytes) } else { err });
  }
  Ok(())
}
