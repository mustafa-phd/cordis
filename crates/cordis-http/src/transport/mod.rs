use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use cordis_core::AbortSignal;
use url::Url;

use crate::body::{HttpResponse, RequestBody};
use crate::error::HttpError;
use crate::headers::HttpHeaders;
use crate::proxy::ResolvedProxy;
use crate::security::HttpTlsConfig;
use crate::settings::RedirectMode;

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(not(target_arch = "wasm32"))]
mod proxy_wire;

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use native::{ConnectDeadlineGuard, ConnectDeadlines};
#[cfg(not(target_arch = "wasm32"))]
pub use native::{NtexHttpTransport, NtexTransportConfig};

#[derive(Clone, Default)]
pub struct FetchInit {
  pub method: String,
  pub headers: HttpHeaders,
  pub body: RequestBody,
  pub keep_alive: Option<bool>,
  pub pool_idle_timeout: Option<u64>,
  pub pool_max_idle_per_host: Option<usize>,
  pub redirect: RedirectMode,
  pub max_redirects: Option<usize>,
  pub connect_timeout: Option<u64>,
  pub headers_timeout: Option<u64>,
  pub body_timeout: Option<u64>,
  pub max_body_bytes: Option<usize>,
  pub signal: Option<AbortSignal>,
  pub pinned_addrs: Option<Vec<SocketAddr>>,
  pub block_private_ips: bool,
  pub allow_loopback: bool,
  pub tls: Option<Arc<HttpTlsConfig>>,
  pub proxy: Option<ResolvedProxy>,
}

pub type FetchFuture = Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send>>;

pub trait HttpTransport: Send + Sync + 'static {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture;
  fn close(&self) {}
  fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    self.close();
    Box::pin(std::future::ready(()))
  }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct WasmStubTransport;
impl HttpTransport for WasmStubTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), "unavailable on wasm32", None)) })
  }
}

pub fn default_transport() -> Arc<dyn HttpTransport> {
  #[cfg(not(target_arch = "wasm32"))]
  return Arc::new(NtexHttpTransport::new());
  #[cfg(target_arch = "wasm32")]
  return Arc::new(WasmStubTransport);
}
