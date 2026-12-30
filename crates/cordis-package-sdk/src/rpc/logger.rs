//! Structured logger RPC client (`service = "logger"`).
use super::*;
use crate::services::{SERVICE_LOGGER, logger::LogEntry, logger::LogEntryRef, logger::LogLevel};
rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }
macro_rules! logger_level_fns {
  ($($name:ident => $level:ident;)*) => {
    $(pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> {
      let entry = LogEntryRef { level: LogLevel::$level, target: target.as_ref(), message: message.as_ref(), fields: &[] as &[(&str, &str)] };
      rpc_raw(SERVICE_LOGGER, "log", &entry).map(|_| ())
    })*
  };
}
logger_level_fns! { error => Error; warn => Warn; info => Info; debug => Debug; trace => Trace; }
macro_rules! logger_methods {
  ($($name:ident / $with_name:ident => $level:ident;)*) => { $(
    pub fn $name(&self, message: impl AsRef<str>) -> Result<(), String> { self.log(LogLevel::$level, message) }
    pub fn $with_name<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, message: impl AsRef<str>, fields: I) -> Result<(), String> {
      self.log_with_fields(LogLevel::$level, message, fields)
    }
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
    let entry = LogEntryRef { level, target: &self.target, message: message.as_ref(), fields: self.fields.as_slice() };
    rpc_raw(SERVICE_LOGGER, "log", &entry).map(|_| ())
  }
  pub fn with_fields<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, fields: I) -> Self {
    let iter = fields.into_iter();
    self.fields.reserve(iter.size_hint().0.min(64));
    self.fields.extend(iter.map(|(k, v)| (k.into(), v.into())));
    self
  }
  pub fn log_with_fields<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, level: LogLevel, message: impl AsRef<str>, fields: I) -> Result<(), String> {
    let iter = fields.into_iter();
    let exact = match iter.size_hint() {
      (lo, Some(hi)) if lo == hi => {
        let total = self.fields.len().checked_add(lo).ok_or_else(|| payload_too_large(usize::MAX))?;
        if total >= DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2 {
          return Err(payload_too_large(total.saturating_mul(2)));
        }
        Some(lo)
      }
      _ => None,
    };
    let max_extra = exact.unwrap_or_else(|| (DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2).saturating_sub(self.fields.len()));
    let mut extra = Vec::with_capacity(exact.unwrap_or(0).min(16));
    for item in iter {
      if extra.len() >= max_extra {
        return Err(if exact.is_some() { String::from("fields iterator exceeded size_hint") } else { payload_too_large(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1) });
      }
      extra.push(item);
    }
    if exact.is_some_and(|n| extra.len() != n) {
      return Err(String::from("fields iterator shorter than size_hint"));
    }
    let mut all: Vec<(&str, &str)> = Vec::with_capacity(self.fields.len() + extra.len());
    all.extend(self.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    all.extend(extra.iter().map(|(k, v)| (k.as_ref(), v.as_ref())));
    let entry = LogEntryRef { level, target: &self.target, message: message.as_ref(), fields: all.as_slice() };
    rpc_raw(SERVICE_LOGGER, "log", &entry).map(|_| ())
  }
  logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
}
