#![forbid(unsafe_code)]
//! Pure-Rust HTTP and SSE client service (`std:http`) built on `ntex`.

macro_rules! ensure {
  ($cond:expr, $err:expr) => {
    if !($cond) {
      return Err($err);
    }
  };
}
macro_rules! bail_if {
  ($cond:expr) => {
    if $cond {
      return;
    }
  };
  ($cond:expr, $ret:expr) => {
    if $cond {
      return $ret;
    }
  };
}
macro_rules! option_setters { ($($f:ident: $t:ty),* $(,)?) => { $(pub fn $f(mut self, v: $t) -> Self { self.$f = Some(v); self })* }; }
macro_rules! value_setters { ($($f:ident: $t:ty),* $(,)?) => { $(pub fn $f(mut self, v: $t) -> Self { self.$f = v; self })* }; }
pub(crate) use {option_setters, value_setters};

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn select_either<A, B>(a: impl std::future::Future<Output = A>, b: impl std::future::Future<Output = B>) -> futures_util::future::Either<A, B> {
  futures_util::pin_mut!(a, b);
  match futures_util::future::select(a, b).await {
    futures_util::future::Either::Left((v, _)) => futures_util::future::Either::Left(v),
    futures_util::future::Either::Right((v, _)) => futures_util::future::Either::Right(v),
  }
}

#[inline]
pub(crate) fn trim_ascii_fast(v: &str) -> &str {
  let b = v.as_bytes();
  if !b.is_empty() && b[0].is_ascii() && b[b.len() - 1].is_ascii() { v.trim_ascii() } else { v.trim() }
}

#[inline]
pub(crate) fn parse_ascii_u64(b: &[u8]) -> Option<u64> {
  bail_if!(b.is_empty() || b[0].wrapping_sub(b'0') > 9, None);
  b.iter().try_fold(0u64, |acc, &c| {
    let d = c.wrapping_sub(b'0');
    (d <= 9).then(|| acc.checked_mul(10)?.checked_add(u64::from(d))).flatten()
  })
}

macro_rules! impl_key_lookup {
  ($t:ident, $m:ident, $o:ty, $r:ty) => {
    trait $t {
      fn $m(&self) -> $r;
    }
    impl $t for $o {
      fn $m(&self) -> $r {
        self.as_ref()
      }
    }
    impl $t for $r {
      fn $m(&self) -> $r {
        *self
      }
    }
    impl<'a> std::borrow::Borrow<dyn $t + 'a> for $o {
      fn borrow(&self) -> &(dyn $t + 'a) {
        self
      }
    }
    impl PartialEq for dyn $t + '_ {
      fn eq(&self, o: &Self) -> bool {
        self.$m() == o.$m()
      }
    }
    impl Eq for dyn $t + '_ {}
    impl std::hash::Hash for dyn $t + '_ {
      fn hash<H: std::hash::Hasher>(&self, s: &mut H) {
        std::hash::Hash::hash(&self.$m(), s);
      }
    }
    impl PartialEq for $o {
      fn eq(&self, o: &Self) -> bool {
        (self as &dyn $t) == (o as &dyn $t)
      }
    }
    impl Eq for $o {}
    impl std::hash::Hash for $o {
      fn hash<H: std::hash::Hasher>(&self, s: &mut H) {
        std::hash::Hash::hash(self as &dyn $t, s);
      }
    }
  };
}
pub(crate) use impl_key_lookup;
#[derive(Debug, Clone, Copy)]
pub(crate) struct AsciiStr<'a>(pub(crate) &'a str);
impl PartialEq for AsciiStr<'_> {
  fn eq(&self, other: &Self) -> bool {
    self.0.eq_ignore_ascii_case(other.0)
  }
}
impl Eq for AsciiStr<'_> {}
impl std::hash::Hash for AsciiStr<'_> {
  fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
    hash_ascii_lower(self.0, state);
  }
}
pub(crate) fn hash_ascii_lower(s: &str, h: &mut impl std::hash::Hasher) {
  use std::hash::Hash;
  let bytes = s.as_bytes();
  bytes.len().hash(h);
  bail_if!(!bytes.iter().any(u8::is_ascii_uppercase), h.write(bytes));
  let mut buf = [0u8; 64];
  for chunk in bytes.chunks(64) {
    buf.iter_mut().zip(chunk).for_each(|(d, &b)| *d = b.to_ascii_lowercase());
    h.write(&buf[..chunk.len()]);
  }
}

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

pub use body::{BoxByteStream, ChunkBatch, CompressionEncoding, HttpRequestMeta, HttpResponse, HttpVersion, RequestBody, ResponseBody, iter_content_encoding_tokens};
#[cfg(not(target_arch = "wasm32"))]
pub use body::{BoxNativeByteStream, NativeBytesWriter, bytes_to_native, native_to_bytes};
pub use client::{Http, HttpFetchEvent, HttpFetchPayload, RequestBuilder};
pub use error::{ConfigValidationError, HttpError, HttpErrorCode, HttpErrorMeta};
pub use headers::{
  HeaderPatch, HeaderPatchOp, HttpHeaders, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_host, is_valid_http_host_bytes, is_valid_http_token, sanitize_header_value,
  validate_authority_and_host, validate_http_headers,
};
pub use proxy::{HostPatternSet, IpRange, ProxyConfig, ResolvedProxy, parse_bracketed_ipv6, parse_port_bytes, split_host_port};
pub use retry::{
  ResolvedRetryPolicy, RetryBudgetConfig, RetryClassifier, RetryConfig, RetryDecision, compute_backoff_delay, compute_backoff_delay_with_random, parse_retry_after, parse_retry_after_at,
  resolve_retry_policy,
};
pub use settings::{
  DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DECOMPRESSION_RATIO, DEFAULT_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_MAX_IDLE_PER_HOST, HttpConfig, RedirectAction, RedirectHook, RedirectHop, RedirectMode,
  RequestConfig, validate_http_config,
};
pub use transport::{FetchFuture, FetchInit, HttpTransport, WasmStubTransport, default_transport};
#[cfg(not(target_arch = "wasm32"))]
pub use transport::{NtexHttpTransport, NtexTransportConfig};
pub use url::{decode_percent_lenient, decode_percent_strict, from_postcard_bytes, mime_type_for_path, resolve_url, sanitize_parsed_url, sanitize_url, to_postcard_bytes};

pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let s = SchemaType::string;
    let u0 = || SchemaType::integer_range(Some(0), None);
    let any = || SchemaType::object().lenient().build();
    let header_op = SchemaType::union([SchemaType::object().required_field("Set", s()).build(), SchemaType::object().required_field("Append", s()).build(), SchemaType::one_of(["Omit"])]);
    let headers = SchemaType::object().required_field("ops", SchemaType::array(SchemaType::tuple([s(), header_op]).closed().build()).build()).build();
    let proxy = ["http_proxy", "https_proxy", "all_proxy", "no_proxy"].into_iter().fold(SchemaType::object(), |b, k| b.field(k, s().optional(), false)).build();
    let mut b = SchemaType::object();
    for (k, ty, desc) in [
      ("base_url", s().optional(), Some("Default base URL for outbound requests")),
      ("headers", headers, Some("Default request headers")),
      ("timeout", u0().optional(), Some("Total request timeout in milliseconds")),
      ("connect_timeout", u0().optional(), Some("TCP connect timeout in milliseconds")),
      ("retry", any().optional(), Some("Retry policy configuration")),
      ("tls", any().optional(), Some("Outbound TLS configuration")),
      ("proxy", proxy.optional(), Some("Outbound proxy configuration")),
      ("block_private_ips", SchemaType::Boolean.optional(), Some("SSRF protection blocking private IP ranges")),
      ("allow_loopback", SchemaType::Boolean.optional(), Some("Permit requests to loopback addresses")),
      ("https_only", SchemaType::Boolean.optional(), Some("Require HTTPS scheme for all outbound requests")),
      ("resolve_overrides", SchemaType::map(SchemaType::array(s()).build()).optional(), Some("Static hostname-to-SocketAddr DNS overrides")),
      ("redirect", SchemaType::one_of(["follow", "error", "manual"]).optional(), None),
      ("auto_decompress", SchemaType::Boolean.optional(), None),
      ("keep_alive", SchemaType::Boolean.optional(), None),
      ("max_decompression_ratio", u0().optional(), None),
    ] {
      b = desc.into_iter().fold(b.field(k, ty, false), |b, d| b.with_description(d));
    }
    ["headers_timeout", "body_timeout", "max_redirects", "max_body_bytes", "pool_idle_timeout", "pool_max_idle_per_host"].into_iter().fold(b, |b, k| b.field(k, u0().optional(), false)).build()
  });
  &SCHEMA
}
