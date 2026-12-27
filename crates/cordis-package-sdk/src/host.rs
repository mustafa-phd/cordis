#[cfg(target_arch = "wasm32")]
mod imp {
  pub(crate) use crate::wit::cordis::plugin::host::{call, emit, provide, subscribe};
  use crate::{HostLogLevel, wit::cordis::plugin::host as wit_host};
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
  use std::{boxed::Box, cell::RefCell};
  fn unsupported<T>() -> Result<T, String> {
    Err(String::from("cordis:plugin/host@1.0.0 is only available on wasm32 targets"))
  }
  #[doc(hidden)]
  pub type NativeCallHandler = Box<dyn FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String>>;
  #[doc(hidden)]
  #[derive(Default)]
  pub struct NativeHostOverride {
    pub allow_subscribe: bool,
    pub allow_provide: bool,
    pub on_call: Option<NativeCallHandler>,
  }
  std::thread_local! { static OVERRIDE: RefCell<Option<NativeHostOverride>> = const { RefCell::new(None) }; }
  #[doc(hidden)]
  pub fn with_native_host<R>(ov: NativeHostOverride, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<NativeHostOverride>);
    impl Drop for Reset {
      fn drop(&mut self) {
        OVERRIDE.with(|s| *s.borrow_mut() = self.0.take());
      }
    }
    let _reset = Reset(OVERRIDE.with(|s| s.borrow_mut().replace(ov)));
    f()
  }
  fn check_flag(pred: impl FnOnce(&NativeHostOverride) -> bool) -> Result<(), String> {
    OVERRIDE.with(|s| if s.borrow().as_ref().is_some_and(pred) { Ok(()) } else { unsupported() })
  }
  pub(crate) fn log(_level: HostLogLevel, _message: &str) {}
  pub(crate) fn subscribe(_topic: &str) -> Result<(), String> {
    check_flag(|o| o.allow_subscribe)
  }
  pub(crate) fn emit(_topic: &str, _payload: &[u8]) -> Result<u32, String> {
    unsupported()
  }
  pub(crate) fn provide(_service: &str) -> Result<(), String> {
    check_flag(|o| o.allow_provide)
  }
  pub(crate) fn call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let Some(mut h) = OVERRIDE.with(|s| s.borrow_mut().as_mut().and_then(|o| o.on_call.take())) else { return unsupported() };
    let res = h(service, method, payload);
    OVERRIDE.with(|s| {
      if let Some(o) = s.borrow_mut().as_mut() {
        o.on_call = Some(h);
      }
    });
    res
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use imp::{NativeHostOverride, with_native_host};
pub(crate) use imp::{call, emit, log, provide, subscribe};
