#![forbid(unsafe_code)]
//! Pure-Rust HTTP and SSE client service (`std:http`) built on `ntex`.

macro_rules! fwd_methods {
  ($($(#[$m:meta])* $vis:vis fn $name:ident $([$($g:tt)*])? ($($args:tt)*) $(-> $ret:ty)? $(where [$($w:tt)*])? => $body:expr;)*) => {
    $($(#[$m])* $vis fn $name $(<$($g)*>)? ($($args)*) $(-> $ret)? $(where $($w)*)? { $body })*
  };
  ($($sig:item)*) => { $($sig)* };
}
pub(crate) use fwd_methods;

macro_rules! option_setters {
  ($($f:ident: $t:ty),* $(,)?) => {
    $(pub fn $f(mut self, v: $t) -> Self { self.$f = Some(v); self })*
  };
}
pub(crate) use option_setters;

mod body;
mod client;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub mod codec;
mod error;
mod headers;
mod proxy;
mod retry;
pub mod security;
mod settings;
mod transport;
mod url;

pub use self as config;
pub use bytes::Bytes;
pub use cordis_core::{AbortController, AbortSignal, AbortSubscription};
pub use security as ssrf;
pub use security::*;

pub use body::{BoxByteStream, CompressionEncoding, HttpRequestMeta, HttpResponse, RequestBody, ResponseBody};
#[cfg(not(target_arch = "wasm32"))]
pub use body::{BoxNativeByteStream, NativeBytesWriter, bytes_to_native, native_to_bytes};
pub use client::{Http, HttpFetchEvent, HttpFetchPayload, RequestBuilder};
pub use error::{ConfigValidationError, HttpError, HttpErrorCode, HttpErrorMeta};
pub use headers::{HeaderPatch, HeaderPatchOp, HttpHeaders, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token, sanitize_header_value, validate_http_headers};
pub use proxy::{HostPatternSet, IpRange, ProxyConfig, ResolvedProxy, parse_bracketed_ipv6, split_host_port};
pub use retry::{
  ResolvedRetryPolicy, RetryBudgetConfig, RetryClassifier, RetryConfig, RetryDecision, compute_backoff_delay, compute_backoff_delay_with_random, parse_retry_after, parse_retry_after_at,
  resolve_retry_policy,
};
pub use settings::{DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DECOMPRESSION_RATIO, HttpConfig, RedirectAction, RedirectHook, RedirectHop, RedirectMode, RequestConfig, validate_http_config};
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use transport::{ConnectDeadlineGuard, ConnectDeadlines};
pub use transport::{FetchFuture, FetchInit, HttpTransport, WasmStubTransport, default_transport};
#[cfg(not(target_arch = "wasm32"))]
pub use transport::{NtexHttpTransport, NtexTransportConfig};
pub use url::{decode_percent_lenient, decode_percent_strict, from_postcard_bytes, mime_type_for_path, resolve_url, sanitize_parsed_url, sanitize_url, to_postcard_bytes};

pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
    let u0 = || SchemaType::Integer { min: Some(0), max: None };
    let any = || SchemaType::object().lenient().build();
    let mut b = SchemaType::object()
      .lenient()
      .field("base_url", s(), false)
      .with_description("Default base URL for outbound requests")
      .field("headers", SchemaType::Map { values: Box::new(s()) }, false)
      .with_description("Default request headers")
      .field("timeout", u0(), false)
      .with_description("Total request timeout in milliseconds")
      .field("connect_timeout", u0(), false)
      .with_description("TCP connect timeout in milliseconds")
      .field("retry", any(), false)
      .with_description("Retry policy configuration")
      .field("tls", any(), false)
      .with_description("Outbound TLS configuration")
      .field("block_private_ips", SchemaType::Boolean, false)
      .with_description("SSRF protection blocking private IP ranges")
      .field("allow_loopback", SchemaType::Boolean, false)
      .with_description("Permit requests to loopback addresses")
      .field("redirect", SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["follow".into(), "error".into(), "manual".into()]) }, false)
      .field("auto_decompress", SchemaType::Boolean, false)
      .field("keep_alive", SchemaType::Boolean, false)
      .field("max_decompression_ratio", SchemaType::Integer { min: Some(1), max: None }, false)
      .field("proxy_agent", s(), false)
      .field("no_proxy", SchemaType::Array { items: Box::new(s()), max_items: None }, false);
    for k in ["headers_timeout", "body_timeout", "max_redirects", "max_body_bytes", "max_sse_event_bytes"] {
      b = b.field(k, u0(), false);
    }
    b.build()
  });
  &SCHEMA
}
