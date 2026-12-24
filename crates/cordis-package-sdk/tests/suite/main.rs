#![forbid(unsafe_code)]

#[cfg(all(feature = "runtime", feature = "std"))]
pub(crate) mod common {
  use std::collections::BTreeMap;
  use std::sync::{Mutex, MutexGuard};

  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::runtime::{self, dispatch_call};
  use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  use serde::de::DeserializeOwned;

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

  pub(crate) type RecordedRoute = (HttpRouteKind, String, String, String);

  pub(crate) fn register_recording(router: HttpRouter) -> (Vec<u64>, Vec<RecordedRoute>) {
    let mut registered = Vec::new();
    let ids = router
      .register_routes_with(
        |kind, method, path, key| {
          registered.push((kind, method.to_string(), path.to_string(), key.to_string()));
          Ok(registered.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("router registration should succeed");
    (ids, registered)
  }

  pub(crate) fn assert_unsupported<T: std::fmt::Debug>(res: Result<T, String>) {
    assert_eq!(res.unwrap_err(), UNSUPPORTED_HOST_MSG);
  }
}

#[cfg(all(feature = "runtime", feature = "std"))]
mod runtime_and_rpc;
mod wire_and_config;
