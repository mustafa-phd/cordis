//! Structured logger RPC client (`service = "logger"`).

use core::cell::Cell;
use serde::ser::SerializeSeq;

use super::*;
use crate::services::SERVICE_LOGGER;
use crate::services::logger::{LogEntry, LogLevel};

rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }

fn log_borrowed<F: Serialize + ?Sized>(level: LogLevel, target: &str, message: &str, fields: &F) -> Result<(), String> {
  rpc_raw(SERVICE_LOGGER, "log", &(level, target, message, fields)).map(|_| ())
}

struct CombinedFieldsIter<'a, I> {
  defaults: &'a [(String, String)],
  extra_len: usize,
  extra: Cell<Option<I>>,
}

impl<I, K, V> Serialize for CombinedFieldsIter<'_, I>
where
  I: Iterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    let iter = self.extra.take().ok_or_else(|| serde::ser::Error::custom("fields iterator already consumed"))?;
    let mut seq = serializer.serialize_seq(Some(self.defaults.len() + self.extra_len))?;
    for (k, v) in self.defaults {
      seq.serialize_element(&(k.as_str(), v.as_str()))?;
    }
    let mut count = 0usize;
    for (k, v) in iter {
      count += 1;
      if count > self.extra_len {
        return Err(serde::ser::Error::custom("fields iterator exceeded size_hint"));
      }
      seq.serialize_element(&(k.as_ref(), v.as_ref()))?;
    }
    if count != self.extra_len {
      return Err(serde::ser::Error::custom("fields iterator shorter than size_hint"));
    }
    seq.end()
  }
}

macro_rules! logger_level_fns {
  ($($name:ident => $level:ident;)*) => {
    $(pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> { log_borrowed(LogLevel::$level, target.as_ref(), message.as_ref(), &[] as &[(&str, &str)]) })*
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
    self.fields.extend(fields.into_iter().map(|(k, v)| (k.into(), v.into())));
    self
  }
  pub fn entry(&self, level: LogLevel, message: impl Into<String>) -> LogEntry {
    LogEntry { level, target: self.target.clone(), message: message.into(), fields: self.fields.clone() }
  }
  pub fn log(&self, level: LogLevel, message: impl AsRef<str>) -> Result<(), String> {
    log_borrowed(level, &self.target, message.as_ref(), self.fields.as_slice())
  }
  pub fn log_with_fields<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, level: LogLevel, message: impl AsRef<str>, fields: I) -> Result<(), String> {
    let iter = fields.into_iter();
    match iter.size_hint() {
      (lo, Some(hi)) if lo == hi => log_borrowed(level, &self.target, message.as_ref(), &CombinedFieldsIter { defaults: &self.fields, extra_len: lo, extra: Cell::new(Some(iter)) }),
      _ => {
        let extra: Vec<(K, V)> = iter.collect();
        let extra_len = extra.len();
        log_borrowed(level, &self.target, message.as_ref(), &CombinedFieldsIter { defaults: &self.fields, extra_len, extra: Cell::new(Some(extra.into_iter())) })
      }
    }
  }
  logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
}
