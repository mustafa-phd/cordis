//! Structured logger RPC client (`service = "logger"`).
use super::*;
use crate::services::{SERVICE_LOGGER, logger::LogEntry, logger::LogEntryRef, logger::LogLevel};
rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }
pub fn log_fmt(level: LogLevel, target: impl AsRef<str>, args: core::fmt::Arguments<'_>) -> Result<(), String> {
  let target = target.as_ref();
  let send = |message: &str| {
    let entry = LogEntryRef { level, target, message, fields: &[] as &[(&str, &str)] };
    rpc_raw(SERVICE_LOGGER, "log", &entry).map(|_| ())
  };
  match args.as_str() {
    Some(msg) => send(msg),
    None => send(&alloc::fmt::format(args)),
  }
}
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
struct ChainedFields<'a, K, V> {
  base: &'a [(String, String)],
  extra: &'a [(K, V)],
}
impl<K: AsRef<str>, V: AsRef<str>> Serialize for ChainedFields<'_, K, V> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(self.base.len() + self.extra.len()))?;
    for (k, v) in self.base {
      seq.serialize_element(&(k.as_str(), v.as_str()))?;
    }
    for (k, v) in self.extra {
      seq.serialize_element(&(k.as_ref(), v.as_ref()))?;
    }
    seq.end()
  }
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
  pub fn log_fmt(&self, level: LogLevel, args: core::fmt::Arguments<'_>) -> Result<(), String> {
    match args.as_str() {
      Some(msg) => self.log(level, msg),
      None => self.log(level, alloc::fmt::format(args)),
    }
  }
  pub fn with_fields<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, fields: I) -> Self {
    let iter = fields.into_iter();
    self.fields.reserve(iter.size_hint().0.min(64));
    self.fields.extend(iter.map(|(k, v)| (k.into(), v.into())));
    self
  }
  pub fn log_with_fields<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, level: LogLevel, message: impl AsRef<str>, fields: I) -> Result<(), String> {
    let iter = fields.into_iter();
    let max_extra = (DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2).saturating_sub(self.fields.len());
    let lo = iter.size_hint().0;
    if lo > max_extra {
      return Err(payload_too_large(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1));
    }
    let mut extra = Vec::with_capacity(lo.min(16));
    for item in iter {
      if extra.len() >= max_extra {
        return Err(payload_too_large(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1));
      }
      extra.push(item);
    }
    let entry = LogEntryRef { level, target: &self.target, message: message.as_ref(), fields: ChainedFields { base: &self.fields, extra: &extra } };
    rpc_raw(SERVICE_LOGGER, "log", &entry).map(|_| ())
  }
  pub fn log_fmt_with_fields<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(&self, level: LogLevel, args: core::fmt::Arguments<'_>, fields: I) -> Result<(), String> {
    match args.as_str() {
      Some(msg) => self.log_with_fields(level, msg, fields),
      None => self.log_with_fields(level, alloc::fmt::format(args), fields),
    }
  }
  logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
}
#[macro_export]
macro_rules! rpc_log {
  (@level trace) => { $crate::services::logger::LogLevel::Trace };
  (@level debug) => { $crate::services::logger::LogLevel::Debug };
  (@level info) => { $crate::services::logger::LogLevel::Info };
  (@level warn) => { $crate::services::logger::LogLevel::Warn };
  (@level error) => { $crate::services::logger::LogLevel::Error };
  (@level $level:expr) => { $level };
  (trace, $target:expr, $($arg:tt)+) => { $crate::rpc::logger::log_fmt($crate::services::logger::LogLevel::Trace, $target, ::core::format_args!($($arg)+)) };
  (debug, $target:expr, $($arg:tt)+) => { $crate::rpc::logger::log_fmt($crate::services::logger::LogLevel::Debug, $target, ::core::format_args!($($arg)+)) };
  (info, $target:expr, $($arg:tt)+) => { $crate::rpc::logger::log_fmt($crate::services::logger::LogLevel::Info, $target, ::core::format_args!($($arg)+)) };
  (warn, $target:expr, $($arg:tt)+) => { $crate::rpc::logger::log_fmt($crate::services::logger::LogLevel::Warn, $target, ::core::format_args!($($arg)+)) };
  (error, $target:expr, $($arg:tt)+) => { $crate::rpc::logger::log_fmt($crate::services::logger::LogLevel::Error, $target, ::core::format_args!($($arg)+)) };
  (target: $target:expr, $level:tt, $($arg:tt)+) => { $crate::rpc::logger::log_fmt($crate::rpc_log!(@level $level), $target, ::core::format_args!($($arg)+)) };
  (target: $target:expr, $level:expr, $($arg:tt)+) => { $crate::rpc::logger::log_fmt($level, $target, ::core::format_args!($($arg)+)) };
  ($logger:expr, $level:tt, fields: $fields:expr, $($arg:tt)+) => { ($logger).log_fmt_with_fields($crate::rpc_log!(@level $level), ::core::format_args!($($arg)+), $fields) };
  ($logger:expr, $level:expr, fields: $fields:expr, $($arg:tt)+) => { ($logger).log_fmt_with_fields($level, ::core::format_args!($($arg)+), $fields) };
  ($logger:expr, $level:tt, $($arg:tt)+) => { ($logger).log_fmt($crate::rpc_log!(@level $level), ::core::format_args!($($arg)+)) };
  ($logger:expr, $level:expr, $($arg:tt)+) => { ($logger).log_fmt($level, ::core::format_args!($($arg)+)) };
}
