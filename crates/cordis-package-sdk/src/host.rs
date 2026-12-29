#[cfg(target_arch = "wasm32")]
mod imp {
  pub(crate) use crate::wit::cordis::plugin::host::{call, emit, provide, subscribe};
  use crate::{HostLogLevel as H, wit::cordis::plugin::host as wit_host};
  pub(crate) fn log(level: H, message: &str) {
    use wit_host::Level as W;
    let l = match level {
      H::Trace => W::Trace,
      H::Debug => W::Debug,
      H::Info => W::Info,
      H::Warn => W::Warn,
      H::Error => W::Error,
    };
    wit_host::log(l, message);
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod imp {
  use crate::{HostLogLevel, String, Vec};
  fn unsupported<T>() -> Result<T, String> {
    Err(String::from("cordis:plugin/host@1.0.0 is only available on wasm32 targets"))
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
pub(super) use imp::{call, emit, log, provide, subscribe};
