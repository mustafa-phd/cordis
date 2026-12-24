use std::collections::BTreeMap;

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::runtime::{self, dispatch_call};

pub(crate) const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

pub(crate) struct ResetGuard;

impl ResetGuard {
  pub(crate) fn new() -> Self {
    runtime::run_disposers();
    Self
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

pub(crate) fn dispatch_http(key: &str, req: &HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> {
  let bytes = dispatch_call(SERVICE_SERVER, key, &encode(req).unwrap())?;
  decode(&bytes).map_err(|e| e.to_string())
}
