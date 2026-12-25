#[cfg(target_arch = "wasm32")]
mod imp {
  use crate::HostLogLevel;
  pub(crate) use crate::wit::cordis::plugin::host::{self as wit_host, call, emit, provide, subscribe};

  pub(crate) fn log(level: HostLogLevel, message: &str) {
    wit_host::log(
      match level {
        HostLogLevel::Trace => wit_host::Level::Trace,
        HostLogLevel::Debug => wit_host::Level::Debug,
        HostLogLevel::Info => wit_host::Level::Info,
        HostLogLevel::Warn => wit_host::Level::Warn,
        HostLogLevel::Error => wit_host::Level::Error,
      },
      message,
    );
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
  use crate::{HostLogLevel, String, Vec};

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";
  fn unsupported<T>() -> Result<T, String> {
    Err(String::from(UNSUPPORTED_HOST_MSG))
  }
  pub(crate) fn log(_level: HostLogLevel, _message: &str) {}
  pub(crate) fn subscribe(_topic: &str) -> Result<(), String> {
    unsupported()
  }
  pub(crate) fn emit(_topic: &str, _payload: &[u8]) -> Result<u32, String> {
    unsupported()
  }
  pub(crate) fn provide(_service: &str) -> Result<(), String> {
    unsupported()
  }
  pub(crate) fn call(_service: &str, _method: &str, _payload: &[u8]) -> Result<Vec<u8>, String> {
    unsupported()
  }
}

pub(crate) use imp::{call, emit, log, provide, subscribe};
