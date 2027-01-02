use crate::{
  body::{HttpResponse, RequestBody},
  error::HttpError,
  headers::HttpHeaders,
  proxy::ResolvedProxy,
  security::{HttpTlsConfig, SharedDnsResolver},
  settings::{HttpVersionPolicy, InformationalHook, RedirectMode, TcpKeepaliveConfig},
};
use cordis_core::AbortSignal;
use std::{borrow::Cow, future::Future, net::IpAddr, net::SocketAddr, pin::Pin, sync::Arc};
use url::Url;

#[cfg(not(target_arch = "wasm32"))]
mod h1_wire;
#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(not(target_arch = "wasm32"))]
mod proxy_wire;
#[cfg(not(target_arch = "wasm32"))]
mod trailer_wire;
#[cfg(not(target_arch = "wasm32"))]
pub use native::{HAPPY_EYEBALLS_DELAY, NtexHttpTransport, NtexTransportConfig, happy_eyeballs_race, interleave_addrs};
#[derive(Clone, Default)]
pub struct FetchInit {
  pub method: Cow<'static, str>,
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
  pub read_timeout: Option<u64>,
  pub max_body_bytes: Option<usize>,
  pub signal: Option<AbortSignal>,
  pub pinned_addrs: Option<Vec<SocketAddr>>,
  pub block_private_ips: bool,
  pub allow_loopback: bool,
  pub tls: Option<Arc<HttpTlsConfig>>,
  pub proxy: Option<ResolvedProxy>,
  pub http_version: HttpVersionPolicy,
  pub http2_initial_stream_window_size: Option<u32>,
  pub http2_initial_connection_window_size: Option<u32>,
  pub http2_max_frame_size: Option<u32>,
  pub http2_keep_alive_interval: Option<u64>,
  pub unix_socket: Option<String>,
  pub local_address: Option<IpAddr>,
  pub tcp_nodelay: Option<bool>,
  pub tcp_keepalive: Option<TcpKeepaliveConfig>,
  pub capture_trailers: Option<bool>,
  pub capture_timing: Option<bool>,
  pub expect_continue: Option<bool>,
  pub expect_continue_timeout: Option<u64>,
  pub dns_resolver: Option<SharedDnsResolver>,
  pub on_informational: Option<InformationalHook>,
}
pub type FetchFuture = Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send>>;
pub trait HttpTransport: Send + Sync + 'static {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture;
  fn close(&self) {}
  fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    (self.close(), Box::pin(std::future::ready(()))).1
  }
  fn as_any(&self) -> Option<&dyn std::any::Any> {
    None
  }
}
#[derive(Debug, Default, Clone, Copy)]
pub struct WasmStubTransport;
impl HttpTransport for WasmStubTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    if init.unix_socket.is_some() {
      return Box::pin(async { Err(HttpError::config_error("unix_socket is not supported on wasm32")) });
    }
    if init.local_address.is_some() {
      return Box::pin(async { Err(HttpError::config_error("local_address is not supported on wasm32")) });
    }
    if init.tcp_nodelay.is_some() {
      return Box::pin(async { Err(HttpError::config_error("tcp_nodelay is not supported on wasm32")) });
    }
    if init.tcp_keepalive.is_some() {
      return Box::pin(async { Err(HttpError::config_error("tcp_keepalive is not supported on wasm32")) });
    }
    if init.dns_resolver.is_some() {
      return Box::pin(async { Err(HttpError::config_error("dns_resolver is not supported on wasm32")) });
    }
    Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), "unavailable on wasm32", None)) })
  }
}
pub fn default_transport() -> Arc<dyn HttpTransport> {
  #[cfg(not(target_arch = "wasm32"))]
  return Arc::new(NtexHttpTransport::new());
  #[cfg(target_arch = "wasm32")]
  return Arc::new(WasmStubTransport);
}
