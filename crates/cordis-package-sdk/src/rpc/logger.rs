//! Structured logger RPC client (`service = "logger"`).
use super::*;
use crate::services::SERVICE_LOGGER;
use crate::services::logger::{LogEntry, LogLevel};
use cordis_integrity::{write_len_prefixed_bytes, write_varint_u64};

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
fn write_header_slice(buf: &mut [u8], pos: &mut usize, level: LogLevel, target: &str, message: &str, defaults: &[(String, String)], total_fields: usize) {
  buf[*pos] = level_disc(level);
  *pos += 1;
  write_lp_slice(buf, pos, target.as_bytes());
  write_lp_slice(buf, pos, message.as_bytes());
  write_varint_slice(buf, pos, total_fields as u64);
  for (k, v) in defaults {
    write_lp_slice(buf, pos, k.as_bytes());
    write_lp_slice(buf, pos, v.as_bytes());
  }
}

#[cold]
fn write_header_vec(out: &mut Vec<u8>, level: LogLevel, target: &str, message: &str, defaults: &[(String, String)], total_fields: usize) {
  out.push(level_disc(level));
  write_len_prefixed_bytes(out, target.as_bytes());
  write_len_prefixed_bytes(out, message.as_bytes());
  write_varint_u64(out, total_fields as u64);
  for (k, v) in defaults {
    write_len_prefixed_bytes(out, k.as_bytes());
    write_len_prefixed_bytes(out, v.as_bytes());
  }
}

fn log_borrowed(level: LogLevel, target: &str, message: &str, defaults: &[(String, String)]) -> Result<(), String> {
  let total = header_size(target, message, defaults, defaults.len());
  if total > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
    return Err(payload_too_large(total));
  }
  if total <= 256 {
    let mut buf = [0u8; 256];
    let mut pos = 0;
    write_header_slice(&mut buf, &mut pos, level, target, message, defaults, defaults.len());
    return call_raw(SERVICE_LOGGER, "log", &buf[..pos]).map(|_| ());
  }
  let mut out = Vec::with_capacity(total);
  write_header_vec(&mut out, level, target, message, defaults, defaults.len());
  call_raw(SERVICE_LOGGER, "log", &out).map(|_| ())
}

fn log_with_extra<I: Iterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(
  level: LogLevel, target: &str, message: &str, defaults: &[(String, String)], extra_len: usize, iter: I,
) -> Result<(), String> {
  let Some(total) = defaults.len().checked_add(extra_len) else {
    return Err(payload_too_large(usize::MAX));
  };
  if total >= DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2 {
    return Err(payload_too_large(total.saturating_mul(2)));
  }
  let hdr = header_size(target, message, defaults, total);
  if hdr > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
    return Err(payload_too_large(hdr));
  }
  let mut stack = [0u8; 256];
  let mut pos = 0usize;
  let mut heap: Option<Vec<u8>> = if hdr <= 256 {
    write_header_slice(&mut stack, &mut pos, level, target, message, defaults, total);
    None
  } else {
    let mut v = Vec::with_capacity(hdr.saturating_add(extra_len.saturating_mul(16)).min(DEFAULT_MAX_WIRE_PAYLOAD_BYTES));
    write_header_vec(&mut v, level, target, message, defaults, total);
    Some(v)
  };
  let mut count = 0usize;
  for (k, v) in iter {
    count += 1;
    if count > extra_len {
      return Err(String::from("fields iterator exceeded size_hint"));
    }
    let (kb, vb) = (k.as_ref().as_bytes(), v.as_ref().as_bytes());
    let need = lp_len(kb.len()).saturating_add(lp_len(vb.len()));
    if let Some(ref mut buf) = heap {
      let next = buf.len().saturating_add(need);
      if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
        return Err(payload_too_large(next));
      }
      write_len_prefixed_bytes(buf, kb);
      write_len_prefixed_bytes(buf, vb);
    } else if pos + need <= 256 {
      write_lp_slice(&mut stack, &mut pos, kb);
      write_lp_slice(&mut stack, &mut pos, vb);
    } else {
      let next = pos.saturating_add(need);
      if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
        return Err(payload_too_large(next));
      }
      let mut buf = Vec::with_capacity(next.max(512));
      buf.extend_from_slice(&stack[..pos]);
      write_len_prefixed_bytes(&mut buf, kb);
      write_len_prefixed_bytes(&mut buf, vb);
      heap = Some(buf);
    }
  }
  if count != extra_len {
    return Err(String::from("fields iterator shorter than size_hint"));
  }
  let frame = heap.as_deref().unwrap_or(&stack[..pos]);
  call_raw(SERVICE_LOGGER, "log", frame).map(|_| ())
}

macro_rules! logger_level_fns {
  ($($name:ident => $level:ident;)*) => {
    $(pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> { log_borrowed(LogLevel::$level, target.as_ref(), message.as_ref(), &[]) })*
  };
}
logger_level_fns! {
  error => Error;
  warn => Warn;
  info => Info;
  debug => Debug;
  trace => Trace;
}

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
    let iter = fields.into_iter();
    match iter.size_hint() {
      (lo, Some(hi)) if lo == hi => log_with_extra(level, &self.target, message.as_ref(), &self.fields, lo, iter),
      _ => {
        let max_extra = (DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2).saturating_sub(self.fields.len());
        let mut extra = Vec::new();
        for item in iter {
          if extra.len() >= max_extra {
            return Err(payload_too_large(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1));
          }
          extra.push(item);
        }
        let extra_len = extra.len();
        log_with_extra(level, &self.target, message.as_ref(), &self.fields, extra_len, extra.into_iter())
      }
    }
  }
  logger_methods! {
    error / error_with => Error;
    warn / warn_with => Warn;
    info / info_with => Info;
    debug / debug_with => Debug;
    trace / trace_with => Trace;
  }
}
