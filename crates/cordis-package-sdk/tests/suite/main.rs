#![forbid(unsafe_code)]
pub(crate) trait IntoWireVal {
  fn into_wire_val(self) -> cordis_package_sdk::WireConfigValue;
}
macro_rules! impl_wire_val {
  ($($ty:ty => $f:expr),+ $(,)?) => {
    $(impl IntoWireVal for $ty {
      fn into_wire_val(self) -> cordis_package_sdk::WireConfigValue { ($f)(self) }
    })+
  };
}
impl_wire_val!(
  cordis_package_sdk::WireConfigValue => |v| v,
  bool => cordis_package_sdk::WireConfigValue::Bool,
  i64 => cordis_package_sdk::WireConfigValue::Int,
  f64 => cordis_package_sdk::WireConfigValue::Float,
  &str => |s: &str| cordis_package_sdk::WireConfigValue::String(String::from(s)),
  String => cordis_package_sdk::WireConfigValue::String,
);
macro_rules! cfg_val {
  (null) => {
    cordis_package_sdk::WireConfigValue::Null
  };
  ([$($elem:tt)*]) => {
    cordis_package_sdk::WireConfigValue::Array(cfg_val!(@arr [] $($elem)*))
  };
  ({ $($body:tt)* }) => {
    cordis_package_sdk::WireConfigValue::Object(cfg_val!(@obj [] $($body)*))
  };
  ($val:expr) => {
    $crate::IntoWireVal::into_wire_val($val)
  };
  (@arr [$($acc:expr,)*]) => { vec![$($acc),*] };
  (@arr [$($acc:expr,)*] null $(, $($rest:tt)*)?) => {
    cfg_val!(@arr [$($acc,)* cfg_val!(null),] $($($rest)*)?)
  };
  (@arr [$($acc:expr,)*] [$($inner:tt)*] $(, $($rest:tt)*)?) => {
    cfg_val!(@arr [$($acc,)* cfg_val!([$($inner)*]),] $($($rest)*)?)
  };
  (@arr [$($acc:expr,)*] { $($inner:tt)* } $(, $($rest:tt)*)?) => {
    cfg_val!(@arr [$($acc,)* cfg_val!({ $($inner)* }),] $($($rest)*)?)
  };
  (@arr [$($acc:expr,)*] $e:expr $(, $($rest:tt)*)?) => {
    cfg_val!(@arr [$($acc,)* cfg_val!($e),] $($($rest)*)?)
  };
  (@obj [$($acc:expr,)*]) => { vec![$($acc),*] };
  (@obj [$($acc:expr,)*] $k:expr => null $(, $($rest:tt)*)?) => {
    cfg_val!(@obj [$($acc,)* (String::from($k), cfg_val!(null)),] $($($rest)*)?)
  };
  (@obj [$($acc:expr,)*] $k:expr => [$($inner:tt)*] $(, $($rest:tt)*)?) => {
    cfg_val!(@obj [$($acc,)* (String::from($k), cfg_val!([$($inner)*])),] $($($rest)*)?)
  };
  (@obj [$($acc:expr,)*] $k:expr => { $($inner:tt)* } $(, $($rest:tt)*)?) => {
    cfg_val!(@obj [$($acc,)* (String::from($k), cfg_val!({ $($inner)* })),] $($($rest)*)?)
  };
  (@obj [$($acc:expr,)*] $k:expr => $v:expr $(, $($rest:tt)*)?) => {
    cfg_val!(@obj [$($acc,)* (String::from($k), cfg_val!($v)),] $($($rest)*)?)
  };
}
#[cfg(all(feature = "runtime", feature = "std", not(target_arch = "wasm32")))]
pub(crate) mod common {
  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::runtime::{self, dispatch_call};
  use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  use serde::de::DeserializeOwned;
  use std::collections::BTreeMap;
  use std::sync::{Mutex, MutexGuard};
  pub(crate) const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";
  static RUNTIME_LOCK: Mutex<()> = Mutex::new(());
  pub(crate) struct ResetGuard {
    _lock: MutexGuard<'static, ()>,
  }
  impl ResetGuard {
    pub(crate) fn new() -> Self {
      let lock = RUNTIME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
      runtime::run_disposers();
      Self { _lock: lock }
    }
  }
  impl Drop for ResetGuard {
    fn drop(&mut self) {
      runtime::run_disposers();
    }
  }
  pub(crate) fn make_http_request(method: &str, path: &str) -> HttpRequestEnvelope {
    HttpRequestEnvelope { method: String::from(method), url: String::from(path), path: String::from(path), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() }
  }
  pub(crate) fn dispatch_typed<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, String> {
    let bytes = dispatch_call(service, method, &encode(req).unwrap())?;
    decode(&bytes).map_err(|e| e.to_string())
  }
  pub(crate) fn dispatch_http(key: &str, req: &HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> {
    dispatch_typed(SERVICE_SERVER, key, req)
  }
  pub(crate) fn open_stream(key: &str, req: &HttpRequestEnvelope) -> HttpStreamRouteResponse {
    dispatch_typed(SERVICE_SERVER, key, req).expect("open stream route")
  }
  pub(crate) fn pull_chunk(stream_id: u64, max_bytes: Option<u32>) -> Result<HttpStreamChunkResponse, String> {
    dispatch_typed(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &HttpStreamChunkRequest { stream_id, max_bytes })
  }
  pub(crate) fn close_stream(stream_id: u64) -> Result<HttpStreamRouteCloseResponse, String> {
    dispatch_typed(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &HttpStreamRouteCloseRequest { stream_id })
  }
  pub(crate) fn assert_unsupported<T: std::fmt::Debug, E: std::fmt::Display>(res: Result<T, E>) {
    assert_eq!(res.unwrap_err().to_string(), UNSUPPORTED_HOST_MSG);
  }
}
#[cfg(all(feature = "runtime", feature = "std", not(target_arch = "wasm32")))]
mod runtime_and_rpc;
#[cfg(not(target_arch = "wasm32"))]
mod wasi_extractors;
#[cfg(not(target_arch = "wasm32"))]
mod wasi_wrappers;
mod wire_and_config;
