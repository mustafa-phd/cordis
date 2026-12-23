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

  pub(crate) fn emit(topic: &str, payload: &[u8]) -> u32 {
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
  extern crate std;

  use super::*;
  use crate::CordisPlugin;
  use crate::codec::{GuestError, decode, encode};
  use crate::runtime;
  use alloc::format;
  use alloc::string::ToString;
  use core::cell::RefCell;
  use hashbrown::{HashMap, HashSet};
  use serde::{Serialize, de::DeserializeOwned};
  use std::rc::Rc;

  type MockRpcFn = Rc<dyn Fn(&str, &[u8]) -> Result<Vec<u8>, String>>;

  struct MockHostState {
    logs: Vec<(HostLogLevel, String)>,
    subscriptions: HashSet<String>,
    emitted: Vec<(String, Vec<u8>)>,
    provided: HashSet<String>,
    rpc_handlers: HashMap<String, MockRpcFn>,
  }

  impl MockHostState {
    fn new() -> Self {
      Self { logs: Vec::new(), subscriptions: HashSet::new(), emitted: Vec::new(), provided: HashSet::new(), rpc_handlers: HashMap::new() }
    }
  }

  std::thread_local! {
      static MOCK_HOST: RefCell<MockHostState> = RefCell::new(MockHostState::new());
  }

  fn with_host<R>(f: impl FnOnce(&MockHostState) -> R) -> R {
    MOCK_HOST.with(|cell| f(&cell.borrow()))
  }

  fn with_host_mut<R>(f: impl FnOnce(&mut MockHostState) -> R) -> R {
    MOCK_HOST.with(|cell| f(&mut cell.borrow_mut()))
  }

  pub(crate) fn log(level: HostLogLevel, message: &str) {
    with_host_mut(|state| state.logs.push((level, message.to_string())));
  }

  pub(crate) fn subscribe(topic: &str) -> Result<(), String> {
    with_host_mut(|state| {
      state.subscriptions.insert(topic.to_string());
      Ok(())
    })
  }

  pub(crate) fn emit(topic: &str, payload: &[u8]) -> u32 {
    with_host_mut(|state| {
      state.emitted.push((topic.to_string(), payload.to_vec()));
      u32::from(state.subscriptions.contains(topic))
    })
  }

  pub(crate) fn provide(service: &str) -> Result<(), String> {
    with_host_mut(|state| {
      if !state.provided.insert(service.to_string()) {
        return Err(format!("service \"{service}\" is already provided"));
      }
      Ok(())
    })
  }

  pub(crate) fn call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let handler = with_host(|state| state.rpc_handlers.get(service).cloned());
    match handler {
      Some(h) => h(method, payload),
      None => Err(format!("no mock service \"{service}\" registered")),
    }
  }

  /// Native unit-test harness for `cordis:plugin@1.0.0` guests.
  pub struct TestHarness;

  impl Default for TestHarness {
    fn default() -> Self {
      Self::new()
    }
  }

  impl TestHarness {
    /// Creates a clean thread-local test harness, resetting runtime and mock host state.
    pub fn new() -> Self {
      runtime::reset();
      with_host_mut(|state| *state = MockHostState::new());
      Self
    }

    /// Registers a mock host RPC service handler for `host::call`.
    pub fn register_service<F>(&self, service: &str, handler: F) -> &Self
    where
      F: Fn(&str, &[u8]) -> Result<Vec<u8>, String> + 'static,
    {
      with_host_mut(|state| {
        state.rpc_handlers.insert(service.to_string(), Rc::new(handler));
      });
      self
    }

    /// Registers a typed `postcard` mock host RPC service handler.
    pub fn register_typed_service<Req, Res, F>(&self, service: &str, expected_method: &'static str, handler: F) -> &Self
    where
      Req: DeserializeOwned,
      Res: Serialize,
      F: Fn(Req) -> Result<Res, String> + 'static,
    {
      self.register_service(service, move |method, payload| {
        if method != expected_method {
          return Err(format!("unexpected method \"{method}\" (expected \"{expected_method}\")"));
        }
        let req: Req = decode(payload).map_err(|e| e.to_string())?;
        let res = handler(req)?;
        encode(&res).map_err(|e| e.to_string())
      })
    }

    /// Invokes `P::apply` with a `postcard`-encoded configuration value.
    pub fn apply<P: CordisPlugin>(&self, config: &P::Config) -> Result<(), String>
    where
      P::Config: Serialize,
    {
      let bytes = encode(config).map_err(|e| e.to_string())?;
      self.apply_bytes::<P>(&bytes)
    }

    /// Invokes `P::apply` with raw `postcard` configuration bytes.
    pub fn apply_bytes<P: CordisPlugin>(&self, config_bytes: &[u8]) -> Result<(), String> {
      let cfg: P::Config = decode(config_bytes).map_err(|e| format!("config decode failed: {e}"))?;
      P::apply(cfg)
    }

    /// Dispatches a `postcard`-encoded event to `P::on_event`.
    pub fn on_event<P: CordisPlugin, T: Serialize + ?Sized>(&self, topic: &str, payload: &T) -> Result<(), String> {
      let bytes = encode(payload).map_err(|e| e.to_string())?;
      P::on_event(topic, &bytes)
    }

    /// Dispatches a raw event payload to `P::on_event`.
    pub fn on_event_raw<P: CordisPlugin>(&self, topic: &str, payload: &[u8]) -> Result<(), String> {
      P::on_event(topic, payload)
    }

    /// Invokes `P::on_call` with a `postcard`-encoded request and decodes the response.
    pub fn on_call<P: CordisPlugin, Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
      let bytes = encode(req)?;
      let resp = P::on_call(service, method, &bytes).map_err(GuestError::Host)?;
      decode(&resp)
    }

    /// Invokes `P::on_call` with raw bytes.
    pub fn on_call_raw<P: CordisPlugin>(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
      P::on_call(service, method, payload)
    }

    /// Invokes `P::dispose`.
    pub fn dispose<P: CordisPlugin>(&self) {
      P::dispose();
    }

    /// Returns all emitted `(topic, payload)` pairs recorded by the mock host.
    pub fn emitted(&self) -> Vec<(String, Vec<u8>)> {
      with_host(|state| state.emitted.clone())
    }

    /// Returns all emitted payloads for `topic` decoded from `postcard`.
    pub fn emitted_events_typed<T: DeserializeOwned>(&self, topic: &str) -> Result<Vec<T>, GuestError> {
      let payloads: Vec<Vec<u8>> = with_host(|state| state.emitted.iter().filter(|(t, _)| t == topic).map(|(_, p)| p.clone()).collect());
      payloads.iter().map(|bytes| decode(bytes)).collect()
    }

    /// Returns all subscribed topic names.
    pub fn subscriptions(&self) -> Vec<String> {
      with_host(|state| state.subscriptions.iter().cloned().collect())
    }

    /// Returns all provided service names.
    pub fn provided_services(&self) -> Vec<String> {
      with_host(|state| state.provided.iter().cloned().collect())
    }

    /// Returns all captured `(level, message)` log entries.
    pub fn logs(&self) -> Vec<(HostLogLevel, String)> {
      with_host(|state| state.logs.clone())
    }
  }
}

pub(crate) use imp::{call, emit, log, provide, subscribe};

#[cfg(not(target_arch = "wasm32"))]
pub use imp::TestHarness;
