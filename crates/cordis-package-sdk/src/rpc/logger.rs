//! Structured logger RPC client (`service = "logger"`).
use super::*;
use crate::services::{SERVICE_LOGGER, logger::LogEntry, logger::LogEntryRef, logger::LogLevel};
use core::cell::RefCell;
use serde::ser::{Error as _, SerializeSeq as _};
rpc_fns! { SERVICE_LOGGER; log(entry: &LogEntry) => "log", entry => (); }
struct CombinedFields<'a, I> {
  defaults: &'a [(String, String)],
  extra: RefCell<Option<I>>,
  extra_len: usize,
  err: core::cell::Cell<Option<&'static str>>,
}
impl<I, K, V> Serialize for CombinedFields<'_, I>
where
  I: Iterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    let total = self.defaults.len().checked_add(self.extra_len).ok_or_else(|| S::Error::custom("fields length overflow"))?;
    let mut seq = serializer.serialize_seq(Some(total))?;
    for (k, v) in self.defaults {
      seq.serialize_element(&(k.as_str(), v.as_str()))?;
    }
    let Some(iter) = self.extra.borrow_mut().take() else {
      self.err.set(Some("fields iterator already consumed"));
      return Err(S::Error::custom("fields iterator already consumed"));
    };
    let mut count = 0usize;
    for (k, v) in iter {
      count += 1;
      if count > self.extra_len {
        self.err.set(Some("fields iterator exceeded size_hint"));
        return Err(S::Error::custom("fields iterator exceeded size_hint"));
      }
      seq.serialize_element(&(k.as_ref(), v.as_ref()))?;
    }
    if count != self.extra_len {
      self.err.set(Some("fields iterator shorter than size_hint"));
      return Err(S::Error::custom("fields iterator shorter than size_hint"));
    }
    seq.end()
  }
}
fn log_with_extra<I: Iterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(
  level: LogLevel, target: &str, message: &str, defaults: &[(String, String)], extra_len: usize, iter: I,
) -> Result<(), String> {
  let total = defaults.len().checked_add(extra_len).ok_or_else(|| payload_too_large(usize::MAX))?;
  if total >= DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2 {
    return Err(payload_too_large(total.saturating_mul(2)));
  }
  let entry = LogEntryRef { level, target, message, fields: CombinedFields { defaults, extra: RefCell::new(Some(iter)), extra_len, err: core::cell::Cell::new(None) } };
  let payload = crate::codec::encode_bounded(&entry, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).map_err(|e| entry.fields.err.get().map_or_else(|| e.to_string(), String::from))?;
  call_raw(SERVICE_LOGGER, "log", &payload).map(|_| ())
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
    let mut iter = fields.into_iter();
    if let (lo, Some(hi)) = iter.size_hint()
      && lo == hi
    {
      return log_with_extra(level, &self.target, message.as_ref(), &self.fields, lo, iter);
    }
    let max_extra = (DEFAULT_MAX_WIRE_PAYLOAD_BYTES / 2).saturating_sub(self.fields.len());
    let extra = iter.try_fold(Vec::new(), |mut v, item| {
      if v.len() >= max_extra {
        Err(payload_too_large(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 1))
      } else {
        v.push(item);
        Ok(v)
      }
    })?;
    log_with_extra(level, &self.target, message.as_ref(), &self.fields, extra.len(), extra.into_iter())
  }
  logger_methods! { error / error_with => Error; warn / warn_with => Warn; info / info_with => Info; debug / debug_with => Debug; trace / trace_with => Trace; }
}
