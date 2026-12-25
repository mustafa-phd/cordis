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
