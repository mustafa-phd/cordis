//! Structured logger RPC client (`service = "logger"`).

use core::cell::Cell;

use super::*;
use crate::codec::DEFAULT_MAX_WIRE_PAYLOAD_BYTES;
use crate::services::SERVICE_LOGGER;
use crate::services::logger::{LogEntry, LogLevel};

rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }

struct FieldsSeq<'a, I> {
  defaults: &'a [(String, String)],
  extra: Cell<Option<I>>,
  extra_len: usize,
  mismatch: &'a Cell<Option<&'static str>>,
}

impl<I, K, V> Serialize for FieldsSeq<'_, I>
where
  I: Iterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::{Error, SerializeSeq};
    let mut seq = serializer.serialize_seq(Some(self.defaults.len() + self.extra_len))?;
    for (k, v) in self.defaults {
      seq.serialize_element(&(k.as_str(), v.as_str()))?;
    }
    let mut count = 0usize;
    if let Some(iter) = self.extra.take() {
      for (k, v) in iter {
        count += 1;
        if count > self.extra_len {
          let msg = "fields iterator exceeded size_hint";
          self.mismatch.set(Some(msg));
          return Err(S::Error::custom(msg));
        }
        seq.serialize_element(&(k.as_ref(), v.as_ref()))?;
      }
    }
    if count != self.extra_len {
      let msg = "fields iterator shorter than size_hint";
      self.mismatch.set(Some(msg));
      return Err(S::Error::custom(msg));
    }
    seq.end()
  }
}

fn payload_too_large(size: usize) -> String {
  crate::GuestError::PayloadTooLarge { size, limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES }.to_string()
}

fn log_borrowed(level: LogLevel, target: &str, message: &str, defaults: &[(String, String)]) -> Result<(), String> {
  rpc_raw(SERVICE_LOGGER, "log", &(level, target, message, defaults)).map(|_| ())
}

fn log_with_extra<I, K, V>(level: LogLevel, target: &str, message: &str, defaults: &[(String, String)], extra_len: usize, iter: I) -> Result<(), String>
where
  I: Iterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let Some(total) = defaults.len().checked_add(extra_len) else {
    return Err(payload_too_large(usize::MAX));
  };
  if total >= DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2 {
    return Err(payload_too_large(total.saturating_mul(2)));
  }
  let mismatch = Cell::new(None);
  let fields = FieldsSeq { defaults, extra: Cell::new(Some(iter)), extra_len, mismatch: &mismatch };
  let res = rpc_raw(SERVICE_LOGGER, "log", &(level, target, message, fields)).map(|_| ());
  if let Some(msg) = mismatch.get() {
    return Err(String::from(msg));
  }
  res
}

macro_rules! logger_level_fns {
  ($($name:ident => $level:ident;)*) => {
    $(pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> { log_borrowed(LogLevel::$level, target.as_ref(), message.as_ref(), &[]) })*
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
  pub fn with_fields<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, fields: I) -> Self {
    let iter = fields.into_iter();
    self.fields.reserve(iter.size_hint().0.min(64));
    for (k, v) in iter {
      self.fields.push((k.into(), v.into()));
    }
    self
  }
  pub fn entry(&self, level: LogLevel, message: impl Into<String>) -> LogEntry {
    LogEntry { level, target: self.target.clone(), message: message.into(), fields: self.fields.clone() }
  }
  pub fn log(&self, level: LogLevel, message: impl AsRef<str>) -> Result<(), String> {
    log_borrowed(level, &self.target, message.as_ref(), &self.fields)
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
  logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
}
