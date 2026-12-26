#[cfg(target_arch = "wasm32")]
mod imp {
  use crate::HostLogLevel;
  use crate::wit::cordis::plugin::host as wit_host;
  pub(crate) use crate::wit::cordis::plugin::host::{call, emit, provide, subscribe};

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
  use std::boxed::Box;
  use std::cell::RefCell;

  use crate::{HostLogLevel, String, Vec};

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";
  fn unsupported<T>() -> Result<T, String> {
    Err(String::from(UNSUPPORTED_HOST_MSG))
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

  std::thread_local! {
    static OVERRIDE: RefCell<Option<NativeHostOverride>> = const { RefCell::new(None) };
  }

  #[doc(hidden)]
  pub fn with_native_host<R>(ov: NativeHostOverride, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<NativeHostOverride>);
    impl Drop for Reset {
      fn drop(&mut self) {
        OVERRIDE.with(|slot| *slot.borrow_mut() = self.0.take());
      }
    }
    let prev = OVERRIDE.with(|slot| slot.borrow_mut().replace(ov));
    let _reset = Reset(prev);
    f()
  }

  pub(crate) fn log(_level: HostLogLevel, _message: &str) {}
  pub(crate) fn subscribe(_topic: &str) -> Result<(), String> {
    OVERRIDE.with(|slot| if slot.borrow().as_ref().is_some_and(|o| o.allow_subscribe) { Ok(()) } else { unsupported() })
  }
  pub(crate) fn emit(_topic: &str, _payload: &[u8]) -> Result<u32, String> {
    unsupported()
  }
  pub(crate) fn provide(_service: &str) -> Result<(), String> {
    OVERRIDE.with(|slot| if slot.borrow().as_ref().is_some_and(|o| o.allow_provide) { Ok(()) } else { unsupported() })
  }
  pub(crate) fn call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let handler = OVERRIDE.with(|slot| slot.borrow_mut().as_mut().and_then(|o| o.on_call.take()));
    let Some(mut handler) = handler else {
      return unsupported();
    };
    let result = handler(service, method, payload);
    OVERRIDE.with(|slot| {
      if let Some(o) = slot.borrow_mut().as_mut() {
        o.on_call = Some(handler);
      }
    });
    result
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use imp::{NativeHostOverride, with_native_host};
pub(crate) use imp::{call, emit, log, provide, subscribe};
