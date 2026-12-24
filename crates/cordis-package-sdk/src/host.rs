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
  use alloc::boxed::Box;
  use core::cell::RefCell;

  type HostCallHandler = Box<dyn FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String>>;

  std::thread_local! {
    static HOST_CALL_HANDLER: RefCell<Option<HostCallHandler>> = RefCell::new(None);
  }

  struct RestoreHostCallHandler(Option<HostCallHandler>);
  impl Drop for RestoreHostCallHandler {
    fn drop(&mut self) {
      HOST_CALL_HANDLER.with(|cell| *cell.borrow_mut() = self.0.take());
    }
  }

  /// Installs a thread-local native host RPC call handler for the duration of `f`.
  pub(crate) fn with_call_handler<F, R>(handler: F, f: impl FnOnce() -> R) -> R
  where
    F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String> + 'static,
  {
    let prev = HOST_CALL_HANDLER.with(|cell| cell.borrow_mut().replace(Box::new(handler)));
    let _guard = RestoreHostCallHandler(prev);
    f()
  }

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
  pub(crate) fn call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let Some(mut handler) = HOST_CALL_HANDLER.with(|cell| cell.borrow_mut().take()) else {
      return unsupported();
    };
    let res = handler(service, method, payload);
    HOST_CALL_HANDLER.with(|cell| {
      let mut slot = cell.borrow_mut();
      if slot.is_none() {
        *slot = Some(handler);
      }
    });
    res
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use imp::with_call_handler;
pub(crate) use imp::{call, emit, log, provide, subscribe};
