//! Structured logger RPC client (`service = "logger"`).
use super::*;
use crate::services::{SERVICE_LOGGER, logger::LogEntry, logger::LogLevel};

rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }

#[inline]
const fn level_disc(level: LogLevel) -> u8 {
  match level {
    LogLevel::Error => 0,
    LogLevel::Warn => 1,
    LogLevel::Info => 2,
    LogLevel::Debug => 3,
    LogLevel::Trace => 4,
  }
}
#[inline]
fn header_size(target: &str, message: &str, defaults: &[(String, String)], total_fields: usize) -> usize {
  let base = 1usize.saturating_add(lp_len(target.len())).saturating_add(lp_len(message.len())).saturating_add(varint_u64_len(total_fields as u64));
  defaults.iter().fold(base, |acc, (k, v)| acc.saturating_add(lp_len(k.len())).saturating_add(lp_len(v.len())))
}
#[inline]
fn write_header<O: WireOut>(buf: &mut O, level: LogLevel, target: &str, message: &str, defaults: &[(String, String)], total_fields: usize) {
  buf.push_byte(level_disc(level));
  buf.write_lp(target.as_bytes());
  buf.write_lp(message.as_bytes());
  buf.write_varint(total_fields as u64);
  for (k, v) in defaults {
    buf.write_lp(k.as_bytes());
    buf.write_lp(v.as_bytes());
  }
}
fn log_borrowed(level: LogLevel, target: &str, message: &str, defaults: &[(String, String)]) -> Result<(), String> {
  let total = header_size(target, message, defaults, defaults.len());
  send_wire_frame!(SERVICE_LOGGER, "log", total, |out| write_header(&mut out, level, target, message, defaults, defaults.len()))
}
#[inline]
fn finish_fields(count: usize, extra_len: usize, payload: &[u8]) -> Result<(), String> {
  if count != extra_len {
    return Err(String::from("fields iterator shorter than size_hint"));
  }
  call_raw(SERVICE_LOGGER, "log", payload).map(|_| ())
}
#[cold]
fn spill_extra<I: Iterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(mut buf: Vec<u8>, mut count: usize, extra_len: usize, iter: I) -> Result<(), String> {
  for (k, v) in iter {
    count += 1;
    if count > extra_len {
      return Err(String::from("fields iterator exceeded size_hint"));
    }
    let (kb, vb) = (k.as_ref().as_bytes(), v.as_ref().as_bytes());
    let next = buf.len().saturating_add(lp_len(kb.len())).saturating_add(lp_len(vb.len()));
    if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(payload_too_large(next));
    }
    buf.write_lp(kb);
    buf.write_lp(vb);
  }
  finish_fields(count, extra_len, &buf)
}
fn log_with_extra<I: Iterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(
  level: LogLevel, target: &str, message: &str, defaults: &[(String, String)], extra_len: usize, mut iter: I,
) -> Result<(), String> {
  let total = defaults.len().checked_add(extra_len).ok_or_else(|| payload_too_large(usize::MAX))?;
  if total >= DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2 {
    return Err(payload_too_large(total.saturating_mul(2)));
  }
  let hdr = header_size(target, message, defaults, total);
  if hdr > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
    return Err(payload_too_large(hdr));
  }
  if hdr > 256 {
    let mut buf = Vec::with_capacity(hdr.saturating_add(extra_len.saturating_mul(16)).min(DEFAULT_MAX_WIRE_PAYLOAD_BYTES));
    write_header(&mut buf, level, target, message, defaults, total);
    return spill_extra(buf, 0, extra_len, iter);
  }
  let mut stack = [0u8; 256];
  let mut out = SliceOut { buf: &mut stack, pos: 0 };
  write_header(&mut out, level, target, message, defaults, total);
  let mut count = 0usize;
  while let Some((k, v)) = iter.next() {
    count += 1;
    if count > extra_len {
      return Err(String::from("fields iterator exceeded size_hint"));
    }
    let (kb, vb) = (k.as_ref().as_bytes(), v.as_ref().as_bytes());
    let need = lp_len(kb.len()).saturating_add(lp_len(vb.len()));
    if out.pos + need > 256 {
      let mut buf = Vec::with_capacity(out.pos.saturating_add(need).clamp(512, DEFAULT_MAX_WIRE_PAYLOAD_BYTES));
      buf.extend_from_slice(&out.buf[..out.pos]);
      return spill_extra(buf, count - 1, extra_len, core::iter::once((k, v)).chain(iter));
    }
    out.write_lp(kb);
    out.write_lp(vb);
  }
  finish_fields(count, extra_len, &out.buf[..out.pos])
}

macro_rules! logger_level_fns {
  ($($name:ident => $level:ident;)*) => { $(pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> { log_borrowed(LogLevel::$level, target.as_ref(), message.as_ref(), &[]) })* };
}
logger_level_fns! { error => Error; warn => Warn; info => Info; debug => Debug; trace => Trace; }

macro_rules! logger_methods {
  ($($name:ident / $with_name:ident => $level:ident;)*) => { $(
    pub fn $name(&self, message: impl AsRef<str>) -> Result<(), String> { self.log(LogLevel::$level, message) }
    pub fn $with_name<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, message: impl AsRef<str>, fields: I) -> Result<(), String> { self.log_with_fields(LogLevel::$level, message, fields) }
  )* };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logger {
  target: String,
  fields: Vec<(String, String)>,
}
impl Logger {
  pub fn new(target: impl Into<String>) -> Self {
    Self { target: target.into(), fields: Vec::new() }
  }
  pub fn target(&self) -> &str {
    &self.target
  }
  pub fn default_fields(&self) -> &[(String, String)] {
    &self.fields
  }
  pub fn with_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
    self.fields.push((key.into(), value.into()));
    self
  }
  pub fn entry(&self, level: LogLevel, message: impl Into<String>) -> LogEntry {
    LogEntry { level, target: self.target.clone(), message: message.into(), fields: self.fields.clone() }
  }
  pub fn log(&self, level: LogLevel, message: impl AsRef<str>) -> Result<(), String> {
    log_borrowed(level, &self.target, message.as_ref(), &self.fields)
  }
  pub fn with_fields<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, fields: I) -> Self {
    let iter = fields.into_iter();
    self.fields.reserve(iter.size_hint().0.min(64));
    self.fields.extend(iter.map(|(k, v)| (k.into(), v.into())));
    self
  }
  pub fn log_with_fields<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, level: LogLevel, message: impl AsRef<str>, fields: I) -> Result<(), String> {
    let mut iter = fields.into_iter();
    if let (lo, Some(hi)) = iter.size_hint()
      && lo == hi
    {
      return log_with_extra(level, &self.target, message.as_ref(), &self.fields, lo, iter);
    }
    let max_extra = (DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2).saturating_sub(self.fields.len());
    let extra = iter.try_fold(Vec::new(), |mut v, item| {
      if v.len() >= max_extra {
        return Err(payload_too_large(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1));
      }
      v.push(item);
      Ok(v)
    })?;
    log_with_extra(level, &self.target, message.as_ref(), &self.fields, extra.len(), extra.into_iter())
  }
  logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
}
