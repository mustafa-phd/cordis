use alloc::string::String;
use alloc::vec::Vec;

/// Structured log severity level for `cordis:plugin/host@1.0.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostLogLevel {
  Trace,
  Debug,
  Info,
  Warn,
  Error,
}

#[cfg(target_arch = "wasm32")]
mod imp {
  use super::*;
  use crate::wit::cordis::plugin::host;

  pub(crate) fn log(level: HostLogLevel, message: &str) {
    let lvl = match level {
      HostLogLevel::Trace => host::Level::Trace,
      HostLogLevel::Debug => host::Level::Debug,
      HostLogLevel::Info => host::Level::Info,
      HostLogLevel::Warn => host::Level::Warn,
      HostLogLevel::Error => host::Level::Error,
    };
    host::log(lvl, message);
  }

  pub(crate) fn subscribe(topic: &str) -> Result<(), String> {
    host::subscribe(topic)
  }

  pub(crate) fn emit(topic: &str, payload: &[u8]) -> Result<u32, String> {
    host::emit(topic, payload)
  }

  pub(crate) fn provide(service: &str) -> Result<(), String> {
    host::provide(service)
  }

  pub(crate) fn call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    host::call(service, method, payload)
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
  use super::*;

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

  pub(crate) fn log(_level: HostLogLevel, _message: &str) {}

  pub(crate) fn subscribe(_topic: &str) -> Result<(), String> {
    Err(String::from(UNSUPPORTED_HOST_MSG))
  }

  pub(crate) fn emit(_topic: &str, _payload: &[u8]) -> Result<u32, String> {
    Err(String::from(UNSUPPORTED_HOST_MSG))
  }

  pub(crate) fn provide(_service: &str) -> Result<(), String> {
    Err(String::from(UNSUPPORTED_HOST_MSG))
  }

  pub(crate) fn call(_service: &str, _method: &str, _payload: &[u8]) -> Result<Vec<u8>, String> {
    Err(String::from(UNSUPPORTED_HOST_MSG))
  }
}

pub(crate) use imp::{call, emit, log, provide, subscribe};
