//! Structured logger RPC client (`service = "logger"`).

use super::*;
use crate::codec::DEFAULT_MAX_WIRE_PAYLOAD_BYTES;
use crate::runtime::with_scratch_buf;
use crate::services::SERVICE_LOGGER;
use crate::services::logger::{LogEntry, LogLevel};

rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }

#[inline]
fn push_varint(buf: &mut Vec<u8>, mut val: usize) {
  loop {
    let mut byte = (val & 0x7F) as u8;
    val >>= 7;
    if val != 0 {
      byte |= 0x80;
    }
    buf.push(byte);
    if val == 0 {
      break;
    }
  }
}

#[inline]
fn push_str_wire(buf: &mut Vec<u8>, s: &str) {
  push_varint(buf, s.len());
  buf.extend_from_slice(s.as_bytes());
}

#[inline]
fn encode_log_prefix(buf: &mut Vec<u8>, level: LogLevel, target: &str, message: &str, total_fields: usize) {
  buf.push(level as u8);
  push_str_wire(buf, target);
  push_str_wire(buf, message);
  push_varint(buf, total_fields);
}

#[inline]
fn check_wire_bound(len: usize) -> Result<(), String> {
  if len > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
    return Err(crate::GuestError::PayloadTooLarge { size: len, limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES }.to_string());
  }
  Ok(())
}

fn log_fast(level: LogLevel, target: &str, message: &str, preencoded_defaults: &[u8], defaults_len: usize) -> Result<(), String> {
  with_scratch_buf(|buf| {
    let est = 16 + target.len() + message.len() + preencoded_defaults.len();
    if buf.capacity() < est {
      buf.reserve(est - buf.len());
    }
    encode_log_prefix(buf, level, target, message, defaults_len);
    buf.extend_from_slice(preencoded_defaults);
    check_wire_bound(buf.len())?;
    call_raw(SERVICE_LOGGER, "log", buf).map(|_| ())
  })
}

fn log_fast_with_extra<I, K, V>(level: LogLevel, target: &str, message: &str, preencoded_defaults: &[u8], defaults_len: usize, extra_len: usize, iter: I) -> Result<(), String>
where
  I: Iterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  with_scratch_buf(|buf| {
    let total = defaults_len.checked_add(extra_len).ok_or_else(|| String::from("fields count overflow"))?;
    let est = 16 + target.len() + message.len() + preencoded_defaults.len() + extra_len.saturating_mul(24);
    if buf.capacity() < est {
      buf.reserve(est - buf.len());
    }
    encode_log_prefix(buf, level, target, message, total);
    buf.extend_from_slice(preencoded_defaults);
    let mut count = 0usize;
    for (k, v) in iter {
      count += 1;
      if count > extra_len {
        return Err(String::from("fields iterator exceeded size_hint"));
      }
      let (ks, vs) = (k.as_ref(), v.as_ref());
      push_str_wire(buf, ks);
      push_str_wire(buf, vs);
      if buf.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
        return Err(crate::GuestError::PayloadTooLarge { size: buf.len(), limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES }.to_string());
      }
    }
    if count != extra_len {
      return Err(String::from("fields iterator shorter than size_hint"));
    }
    check_wire_bound(buf.len())?;
    call_raw(SERVICE_LOGGER, "log", buf).map(|_| ())
  })
}

macro_rules! logger_level_fns {
  ($($name:ident => $level:ident;)*) => {
    $(pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> { log_fast(LogLevel::$level, target.as_ref(), message.as_ref(), &[], 0) })*
  };
}
logger_level_fns! { error => Error; warn => Warn; info => Info; debug => Debug; trace => Trace; }

macro_rules! logger_methods {
  ($($name:ident / $with_name:ident => $level:ident;)*) => {
    $(
      pub fn $name(&self, message: impl AsRef<str>) -> Result<(), String> { self.log(LogLevel::$level, message) }
      pub fn $with_name<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, message: impl AsRef<str>, fields: I) -> Result<(), String> {
        self.log_with_fields(LogLevel::$level, message, fields)
      }
    )*
  };
}

/// Scoped handle for the Cordis structured `logger` service with a bound target and default fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logger {
  target: String,
  fields: Vec<(String, String)>,
  preencoded_fields: Vec<u8>,
}

impl Logger {
  pub fn new(target: impl Into<String>) -> Self {
    Self { target: target.into(), fields: Vec::new(), preencoded_fields: Vec::new() }
  }
  pub fn target(&self) -> &str {
    &self.target
  }
  pub fn default_fields(&self) -> &[(String, String)] {
    &self.fields
  }
  pub fn with_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
    let (k, v) = (key.into(), value.into());
    push_str_wire(&mut self.preencoded_fields, &k);
    push_str_wire(&mut self.preencoded_fields, &v);
    self.fields.push((k, v));
    self
  }
  pub fn with_fields<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, fields: I) -> Self {
    for (k, v) in fields {
      let (k, v) = (k.into(), v.into());
      push_str_wire(&mut self.preencoded_fields, &k);
      push_str_wire(&mut self.preencoded_fields, &v);
      self.fields.push((k, v));
    }
    self
  }
  pub fn entry(&self, level: LogLevel, message: impl Into<String>) -> LogEntry {
    LogEntry { level, target: self.target.clone(), message: message.into(), fields: self.fields.clone() }
  }
  pub fn log(&self, level: LogLevel, message: impl AsRef<str>) -> Result<(), String> {
    log_fast(level, &self.target, message.as_ref(), &self.preencoded_fields, self.fields.len())
  }
  pub fn log_with_fields<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, level: LogLevel, message: impl AsRef<str>, fields: I) -> Result<(), String> {
    let iter = fields.into_iter();
    match iter.size_hint() {
      (lo, Some(hi)) if lo == hi => log_fast_with_extra(level, &self.target, message.as_ref(), &self.preencoded_fields, self.fields.len(), lo, iter),
      _ => {
        let extra: Vec<(K, V)> = iter.collect();
        let extra_len = extra.len();
        log_fast_with_extra(level, &self.target, message.as_ref(), &self.preencoded_fields, self.fields.len(), extra_len, extra.into_iter())
      }
    }
  }
  logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
}
