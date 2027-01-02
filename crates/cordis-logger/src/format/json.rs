use std::io::{self, Write as _};
use std::sync::Arc;

use cordis_integrity::ascii::fmt_i64;
use cordis_integrity::codec::DEFAULT_MAX_POSTCARD_DEPTH;
use cordis_integrity::encode_hex_lower_stack;
use serde::Serialize;
use serde::ser::{Error as _, SerializeMap as _, SerializeSeq as _};

use super::{
  EMPTY_CORE_SLOT, EncErr, EncodeScratch, FormatOptions, JsonFormatOptions, JsonLevelFormat, TimestampFormat, check_msg_depth, check_val_depth, const_bytes_eq, enc_err_msg, hash_envelope_key, hex4,
  match_utf8_control, utf8_width,
};
use crate::level::LoggerType;
use crate::message::{Bindings, LogValue, Message};
use crate::service::level_allows;
use crate::trace::TraceState;

const LEVEL_LOWER: [&str; 5] = ["error", "warn", "info", "debug", "trace"];
const LEVEL_UPPER: [&str; 5] = ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"];
const OTLP_SEVERITY_NUMBER: [u8; 5] = [17, 13, 9, 5, 1];

#[inline]
fn fmt_u128(mut n: u128, buf: &mut [u8; 32]) -> &str {
  let mut i = buf.len();
  loop {
    i -= 1;
    buf[i] = b'0' + (n % 10) as u8;
    n /= 10;
    if n == 0 {
      break;
    }
  }
  std::str::from_utf8(&buf[i..]).unwrap_or("0")
}

struct OtlpKeyValue<'a, V: Serialize> {
  key: &'a str,
  value: V,
}
impl<V: Serialize> Serialize for OtlpKeyValue<'_, V> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    let mut map = ser.serialize_map(Some(2))?;
    map.serialize_entry("key", self.key)?;
    map.serialize_entry("value", &self.value)?;
    map.end()
  }
}

struct OtlpStrValue<'a>(&'a str);
impl Serialize for OtlpStrValue<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    let mut map = ser.serialize_map(Some(1))?;
    map.serialize_entry("stringValue", self.0)?;
    map.end()
  }
}

struct OtlpIntStrValue<'a>(&'a str);
impl Serialize for OtlpIntStrValue<'_> {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    let mut map = ser.serialize_map(Some(1))?;
    map.serialize_entry("intValue", self.0)?;
    map.end()
  }
}

struct OtlpArrayValues<'a>(&'a [LogValue], usize);
impl Serialize for OtlpArrayValues<'_> {
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    struct Values<'a>(&'a [LogValue], usize);
    impl Serialize for Values<'_> {
      fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_seq(self.0.iter().map(|v| OtlpAnyValue(v, self.1)))
      }
    }
    let mut map = ser.serialize_map(Some(1))?;
    map.serialize_entry("values", &Values(self.0, self.1))?;
    map.end()
  }
}

struct OtlpKvList<'a>(&'a std::collections::BTreeMap<String, LogValue>, usize);
impl Serialize for OtlpKvList<'_> {
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    struct Values<'a>(&'a std::collections::BTreeMap<String, LogValue>, usize);
    impl Serialize for Values<'_> {
      fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_seq(self.0.iter().map(|(k, v)| OtlpKeyValue { key: k, value: OtlpAnyValue(v, self.1) }))
      }
    }
    let mut map = ser.serialize_map(Some(1))?;
    map.serialize_entry("values", &Values(self.0, self.1))?;
    map.end()
  }
}

struct OtlpAnyValue<'a>(&'a LogValue, usize);
impl Serialize for OtlpAnyValue<'_> {
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    match self.0 {
      LogValue::String(s) => OtlpStrValue(s).serialize(ser),
      LogValue::Bool(b) => {
        let mut map = ser.serialize_map(Some(1))?;
        map.serialize_entry("boolValue", b)?;
        map.end()
      }
      LogValue::Int(n) => {
        let mut buf = [0u8; 21];
        OtlpIntStrValue(std::str::from_utf8(fmt_i64(*n, &mut buf)).unwrap_or("0")).serialize(ser)
      }
      LogValue::Uint(n) => {
        let mut buf = [0u8; 32];
        let s = fmt_u128(u128::from(*n), &mut buf);
        if *n <= i64::MAX as u64 { OtlpIntStrValue(s).serialize(ser) } else { OtlpStrValue(s).serialize(ser) }
      }
      LogValue::Float(f) if f.is_finite() => {
        let mut map = ser.serialize_map(Some(1))?;
        map.serialize_entry("doubleValue", f)?;
        map.end()
      }
      LogValue::Float(_) => Err(S::Error::custom("cannot serialize non-finite float to JSON")),
      LogValue::Null => ser.serialize_map(Some(0))?.end(),
      LogValue::Array(_) | LogValue::Object(_) if self.1 >= DEFAULT_MAX_POSTCARD_DEPTH => Err(S::Error::custom(enc_err_msg(EncErr::Depth, 0))),
      LogValue::Array(items) => {
        let mut map = ser.serialize_map(Some(1))?;
        map.serialize_entry("arrayValue", &OtlpArrayValues(items, self.1 + 1))?;
        map.end()
      }
      LogValue::Object(obj) => {
        let mut map = ser.serialize_map(Some(1))?;
        map.serialize_entry("kvlistValue", &OtlpKvList(obj, self.1 + 1))?;
        map.end()
      }
    }
  }
}

struct OtlpBody<'a>(&'a [LogValue]);
impl Serialize for OtlpBody<'_> {
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    if self.0.len() == 1 {
      OtlpAnyValue(&self.0[0], 0).serialize(ser)
    } else {
      let mut map = ser.serialize_map(Some(1))?;
      map.serialize_entry("arrayValue", &OtlpArrayValues(self.0, 0))?;
      map.end()
    }
  }
}

struct OtlpAttributes<'a> {
  name: &'a str,
  bindings: &'a Bindings,
  span_name: Option<&'a str>,
  parent_span_id: Option<&'a str>,
  tracestate: Option<&'a str>,
  code_file_path: Option<&'a str>,
  code_line_number: Option<u32>,
  thread_id: Option<u64>,
  thread_name: Option<&'a str>,
  exception_stacktrace: Option<&'a str>,
}
impl Serialize for OtlpAttributes<'_> {
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    let mut seq = ser.serialize_seq(None)?;
    if !self.name.is_empty() {
      seq.serialize_element(&OtlpKeyValue { key: "logger.name", value: OtlpStrValue(self.name) })?;
    }
    self.bindings.try_for_each_entry(|k, v| seq.serialize_element(&OtlpKeyValue { key: k, value: OtlpAnyValue(v, 0) }))?;
    if let Some(sn) = self.span_name {
      seq.serialize_element(&OtlpKeyValue { key: "span.name", value: OtlpStrValue(sn) })?;
    }
    if let Some(pid) = self.parent_span_id {
      seq.serialize_element(&OtlpKeyValue { key: "parent.span.id", value: OtlpStrValue(pid) })?;
    }
    if let Some(ts) = self.tracestate {
      seq.serialize_element(&OtlpKeyValue { key: "tracestate", value: OtlpStrValue(ts) })?;
    }
    if let Some(path) = self.code_file_path {
      seq.serialize_element(&OtlpKeyValue { key: "code.file.path", value: OtlpStrValue(path) })?;
    }
    if let Some(line) = self.code_line_number {
      let mut buf = [0u8; 32];
      seq.serialize_element(&OtlpKeyValue { key: "code.line.number", value: OtlpIntStrValue(fmt_u128(u128::from(line), &mut buf)) })?;
    }
    if let Some(tid) = self.thread_id {
      let mut buf = [0u8; 32];
      let s = fmt_u128(u128::from(tid), &mut buf);
      if tid <= i64::MAX as u64 {
        seq.serialize_element(&OtlpKeyValue { key: "thread.id", value: OtlpIntStrValue(s) })?;
      } else {
        seq.serialize_element(&OtlpKeyValue { key: "thread.id", value: OtlpStrValue(s) })?;
      }
    }
    if let Some(tn) = self.thread_name {
      seq.serialize_element(&OtlpKeyValue { key: "thread.name", value: OtlpStrValue(tn) })?;
    }
    if let Some(st) = self.exception_stacktrace {
      seq.serialize_element(&OtlpKeyValue { key: "exception.stacktrace", value: OtlpStrValue(st) })?;
    }
    seq.end()
  }
}

struct OtlpLogRecord<'a> {
  time_unix_nano: &'a str,
  severity_number: u8,
  severity_text: &'a str,
  args: &'a [LogValue],
  attributes: OtlpAttributes<'a>,
  trace_id: Option<&'a str>,
  span_id: Option<&'a str>,
  flags: Option<u32>,
}
impl Serialize for OtlpLogRecord<'_> {
  fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
    let mut map = ser.serialize_map(None)?;
    map.serialize_entry("timeUnixNano", self.time_unix_nano)?;
    map.serialize_entry("observedTimeUnixNano", self.time_unix_nano)?;
    map.serialize_entry("severityNumber", &self.severity_number)?;
    map.serialize_entry("severityText", self.severity_text)?;
    if !self.args.is_empty() {
      map.serialize_entry("body", &OtlpBody(self.args))?;
    }
    map.serialize_entry("attributes", &self.attributes)?;
    if let Some(tid) = self.trace_id {
      map.serialize_entry("traceId", tid)?;
    }
    if let Some(sid) = self.span_id {
      map.serialize_entry("spanId", sid)?;
    }
    if let Some(flags) = self.flags {
      map.serialize_entry("flags", &flags)?;
    }
    map.end()
  }
}

fn encode_otlp_json_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  let max_bytes = scratch.max_bytes;
  let mut ts_buf = [0u8; 32];
  let time_unix_nano = fmt_u128(u128::from(msg.ts) * 1_000_000, &mut ts_buf);
  let (tid_buf, sid_buf, pid_buf);
  let (span_name, trace_id, span_id, parent_span_id, flags, tracestate) = match msg.valid_span_context() {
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
      let tracestate = msg.tracestate.as_deref().filter(|ts| !ts.is_empty()).map(TraceState::as_str);
      (msg.span_name.as_deref(), std::str::from_utf8(&tid_buf).ok(), std::str::from_utf8(&sid_buf).ok(), parent_span_id, Some(u32::from(ctx.trace_flags())), tracestate)
    }
    None => (None, None, None, None, None, None),
  };
  let record = OtlpLogRecord {
    time_unix_nano,
    severity_number: OTLP_SEVERITY_NUMBER[msg.kind as usize],
    severity_text: LEVEL_UPPER[msg.kind as usize],
    args: &msg.args,
    attributes: OtlpAttributes {
      name: &msg.name,
      bindings: &msg.bindings,
      span_name,
      parent_span_id,
      tracestate,
      code_file_path: opts.file.then_some(msg.file.as_deref()).flatten(),
      code_line_number: opts.line_number.then_some(msg.line).flatten(),
      thread_id: opts.thread_ids.then(|| msg.thread_id()).flatten(),
      thread_name: opts.thread_names.then(|| msg.thread_name()).flatten(),
      exception_stacktrace: level_allows(opts.stacktrace_level.as_u8(), msg.level).then(|| msg.stacktrace()).flatten(),
    },
    trace_id,
    span_id,
    flags,
  };
  scratch.buf.reserve(256.min(max_bytes));
  let mut writer = BoundedVecWriter { buf: &mut scratch.buf, max_bytes, overflow: false };
  let mut ser = serde_json::Serializer::with_formatter(&mut writer, SafeJsonFormatter);
  let res = record.serialize(&mut ser).map_err(|e| e.to_string()).and_then(|()| writer.write_all(b"\n").map_err(|e| e.to_string()));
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

#[inline(always)]
const fn meta_key_bit(key: &str) -> u16 {
  let b = key.as_bytes();
  match b.len() {
    5 if const_bytes_eq(b, b"spans") => 1 << 1,
    7 if const_bytes_eq(b, b"span_id") => 1 << 3,
    8 if const_bytes_eq(b, b"trace_id") => 1 << 2,
    9 if const_bytes_eq(b, b"span_name") => 1 << 0,
    9 if const_bytes_eq(b, b"thread.id") => 1 << 9,
    10 if const_bytes_eq(b, b"tracestate") => 1 << 6,
    11 if const_bytes_eq(b, b"trace_flags") => 1 << 5,
    11 if const_bytes_eq(b, b"thread.name") => 1 << 10,
    14 if const_bytes_eq(b, b"parent_span_id") => 1 << 4,
    14 if const_bytes_eq(b, b"code.file.path") => 1 << 7,
    16 if const_bytes_eq(b, b"code.line.number") => 1 << 8,
    20 if const_bytes_eq(b, b"exception.stacktrace") => 1 << 11,
    _ => 0,
  }
}

struct JsonEnvelope<'a> {
  json: JsonFormatOptions,
  core_slots: [u8; 16],
  core_len_mask: u32,
  active_core: u8,
  active_meta: u16,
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
  exception_stacktrace: Option<&'a str>,
}

impl JsonEnvelope<'_> {
  #[inline(always)]
  fn core_key(&self, idx: u8) -> &'static str {
    match idx {
      0 => self.json.sn_key,
      1 => self.json.timestamp_key,
      2 => self.json.name_key,
      3 => self.json.type_key,
      4 => self.json.level_key,
      _ => self.json.args_key,
    }
  }

  #[inline(always)]
  fn is_active_envelope_key(&self, key: &str) -> bool {
    if (self.core_len_mask & (1u32 << key.len().min(31))) != 0 {
      let mut slot = hash_envelope_key(key);
      loop {
        let idx = self.core_slots[slot];
        if idx == EMPTY_CORE_SLOT {
          break;
        }
        if (self.active_core & (1u8 << idx)) != 0 && key == self.core_key(idx) {
          return true;
        }
        slot = (slot + 1) & 15;
      }
    }
    self.active_meta != 0 && (self.active_meta & meta_key_bit(key)) != 0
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
    #[inline(always)]
    fn ser_opt<M: serde::ser::SerializeMap, V: Serialize>(map: &mut M, key: &str, val: Option<V>) -> Result<(), M::Error> {
      if let Some(v) = val {
        map.serialize_entry(key, &v)?;
      }
      Ok(())
    }
    ser_opt(&mut map, "span_name", self.span_name)?;
    ser_opt(&mut map, "spans", self.spans)?;
    ser_opt(&mut map, "trace_id", self.trace_id)?;
    ser_opt(&mut map, "span_id", self.span_id)?;
    ser_opt(&mut map, "parent_span_id", self.parent_span_id)?;
    ser_opt(&mut map, "trace_flags", self.trace_flags)?;
    ser_opt(&mut map, "tracestate", self.tracestate)?;
    ser_opt(&mut map, "code.file.path", self.code_file_path)?;
    ser_opt(&mut map, "code.line.number", self.code_line_number)?;
    ser_opt(&mut map, "thread.id", self.thread_id)?;
    ser_opt(&mut map, "thread.name", self.thread_name)?;
    ser_opt(&mut map, "exception.stacktrace", self.exception_stacktrace)?;
    map.end()
  }
}

pub(super) fn encode_json_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  if opts.json.is_otlp() {
    return encode_otlp_json_into(opts, msg, scratch);
  }
  let (core_slots, core_len_mask) = scratch.resolve_json_core_slots(&opts.json)?;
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
  let exception_stacktrace = level_allows(opts.stacktrace_level.as_u8(), msg.level).then(|| msg.stacktrace()).flatten();
  let (active_core, active_meta) = if opts.json.bindings_key.is_none() {
    let o = &opts.json;
    let ac = u8::from(!o.sn_key.is_empty())
      | (u8::from(ts.is_some() && !o.timestamp_key.is_empty()) << 1)
      | (u8::from(!o.name_key.is_empty()) << 2)
      | (u8::from(!o.type_key.is_empty()) << 3)
      | (u8::from(!o.level_key.is_empty()) << 4)
      | (u8::from(!o.args_key.is_empty()) << 5);
    let am = u16::from(span_name.is_some())
      | (u16::from(spans.is_some()) << 1)
      | (u16::from(trace_id.is_some()) << 2)
      | (u16::from(span_id.is_some()) << 3)
      | (u16::from(parent_span_id.is_some()) << 4)
      | (u16::from(trace_flags.is_some()) << 5)
      | (u16::from(tracestate.is_some()) << 6)
      | (u16::from(code_file_path.is_some()) << 7)
      | (u16::from(code_line_number.is_some()) << 8)
      | (u16::from(thread_id.is_some()) << 9)
      | (u16::from(thread_name.is_some()) << 10)
      | (u16::from(exception_stacktrace.is_some()) << 11);
    (ac, am)
  } else {
    (0, 0)
  };
  let env = JsonEnvelope {
    json: opts.json,
    core_slots,
    core_len_mask,
    active_core,
    active_meta,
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
    exception_stacktrace,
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
