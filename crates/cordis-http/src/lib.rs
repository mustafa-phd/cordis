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
macro_rules! duration_setters { ($($f:ident => $t:ident),* $(,)?) => { $(pub fn $f(self, d: std::time::Duration) -> Self { self.$t(crate::settings::duration_to_ms(d)) })* }; }
macro_rules! default_new {
  () => {
    pub fn new() -> Self {
      Self::default()
    }
  };
}
macro_rules! http_version_setters {
  () => {
    pub fn http1_only(self) -> Self {
      self.http_version(HttpVersionPolicy::Http1Only)
    }
    pub fn http2_only(self) -> Self {
      self.http_version(HttpVersionPolicy::Http2Only)
    }
    pub fn http2_prior_knowledge(self) -> Self {
      self.http_version(HttpVersionPolicy::Http2PriorKnowledge)
    }
  };
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn select_either<A, B>(a: impl Future<Output = A>, b: impl Future<Output = B>) -> Result<A, B> {
  futures_util::pin_mut!(a, b);
  match futures_util::future::select(a, b).await {
    futures_util::future::Either::Left((v, _)) => Ok(v),
    futures_util::future::Either::Right((v, _)) => Err(v),
  }
}
#[inline]
pub(crate) fn trim_ascii_fast(v: &str) -> &str {
  let b = v.as_bytes();
  if !b.is_empty() && b[0].is_ascii() && b[b.len() - 1].is_ascii() { v.trim_ascii() } else { v.trim() }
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
#[doc(hidden)]
#[derive(Default)]
pub struct IdentityHasher(u64);
impl std::hash::Hasher for IdentityHasher {
  #[inline(always)]
  fn finish(&self) -> u64 {
    self.0
  }
  #[inline(always)]
  fn write(&mut self, bytes: &[u8]) {
    for &b in bytes {
      self.0 = self.0.wrapping_mul(0x100000001b3) ^ u64::from(b);
    }
  }
  #[inline(always)]
  fn write_u64(&mut self, i: u64) {
    self.0 = i;
  }
}
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct IdentityBuildHasher;
impl std::hash::BuildHasher for IdentityBuildHasher {
  type Hasher = IdentityHasher;
  #[inline(always)]
  fn build_hasher(&self) -> IdentityHasher {
    IdentityHasher(0)
  }
}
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
#[inline]
pub(crate) fn for_each_ascii_lower_chunk(bytes: &[u8], mut f: impl FnMut(&[u8])) {
  bail_if!(!bytes.iter().any(u8::is_ascii_uppercase), f(bytes));
  let mut buf = [0u8; 64];
  for chunk in bytes.chunks(64) {
    buf.iter_mut().zip(chunk).for_each(|(d, &b)| *d = b.to_ascii_lowercase());
    f(&buf[..chunk.len()]);
  }
}
pub(crate) fn hash_ascii_lower(s: &str, h: &mut impl std::hash::Hasher) {
  use std::hash::Hash;
  let bytes = s.as_bytes();
  bytes.len().hash(h);
  for_each_ascii_lower_chunk(bytes, |c| h.write(c));
}
mod addr;
mod body;
mod cache;
mod client;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub mod codec;
mod error;
mod headers;
mod local;
pub mod multipart;
mod proxy;
mod retry;
pub mod security;
mod settings;
mod sse;
mod transport;
mod url;
pub use addr::{parse_bracketed_ipv6, parse_ip, parse_ip_raw, parse_port_bytes, split_host_port};
pub use body::{
  BoxByteStream, ChunkBatch, CompressionEncoding, HttpRequestMeta, HttpResponse, HttpTiming, HttpVersion, RequestBody, ResponseBody, TrailersFuture, WireBytes, iter_content_encoding_tokens,
  ready_trailers,
};
#[cfg(not(target_arch = "wasm32"))]
pub use body::{BoxNativeByteStream, NativeBytesWriter, Upgraded, bytes_to_native, native_to_bytes};
pub use bytes::Bytes;
pub use cache::{
  CacheConfig, CacheControl, CacheFuture, CacheKey, CacheMode, CachedResponse, DEFAULT_CACHE_MAX_BYTES, DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_MAX_ENTRY_BYTES, DEFAULT_CACHE_MAX_VARIANTS,
  FreshnessDecision, HttpCacheStore, MemoryCacheStore, SharedCacheStore, parse_cache_control,
};
pub use client::{Http, HttpFetchEvent, HttpFetchPayload, RequestBuilder};
pub use cordis_core::{AbortController, AbortSignal, AbortSubscription};
pub use error::{ConfigValidationError, HttpError, HttpErrorCode, HttpErrorMeta};
pub use headers::{
  HeaderPatch, HeaderPatchOp, HttpHeaders, is_valid_http_field_value, is_valid_http_host, is_valid_http_host_bytes, is_valid_http_token, sanitize_header_value, validate_authority_and_host,
  validate_http_headers,
};
pub use multipart::{Form, Part};
pub use proxy::{HostPatternSet, IntoProxy, IpRange, ProxyConfig, ProxyResolver, ProxyScheme, ResolvedProxy};
pub use retry::{
  ResolvedRetryPolicy, RetryBudgetConfig, RetryClassifier, RetryConfig, RetryDecision, compute_backoff_delay, compute_backoff_delay_with_random, parse_retry_after, parse_retry_after_at,
  resolve_retry_policy,
};
pub use security::*;
pub use settings::{
  DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DECOMPRESSION_RATIO, DEFAULT_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_MAX_IDLE_PER_HOST, HTTP2_MAX_FRAME_SIZE, HTTP2_MAX_WINDOW_SIZE, HTTP2_MIN_CONNECTION_WINDOW_SIZE,
  HTTP2_MIN_FRAME_SIZE, HttpConfig, HttpVersionPolicy, InformationalHook, InformationalResponse, RedirectAction, RedirectHook, RedirectHop, RedirectMode, RequestConfig, TcpKeepaliveConfig,
  validate_http_config,
};
pub use sse::{DEFAULT_SSE_MAX_EVENT_BYTES, DEFAULT_SSE_MAX_LINE_BYTES, SseConfig, SseEvent, SseStream};
pub use transport::{FetchFuture, FetchInit, HttpTransport, WasmStubTransport, default_transport};
#[cfg(not(target_arch = "wasm32"))]
pub use transport::{HAPPY_EYEBALLS_DELAY, NtexHttpTransport, NtexTransportConfig, happy_eyeballs_race, interleave_addrs};
pub use url::{decode_percent_lenient, decode_percent_strict, from_postcard_bytes, mime_type_for_path, resolve_url, sanitize_parsed_url, sanitize_url, to_postcard_bytes};
pub fn config_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::SchemaType;
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let s = SchemaType::string;
    let u0 = || SchemaType::integer_range(Some(0), None);
    let any = || SchemaType::object().lenient().build();
    let header_op = SchemaType::union([SchemaType::object().required_field("Set", s()).build(), SchemaType::object().required_field("Append", s()).build(), SchemaType::one_of(["Omit"])]);
    let headers = SchemaType::object().required_field("ops", SchemaType::array(SchemaType::tuple([s(), header_op]).closed().build()).build()).build();
    let proxy_headers = SchemaType::array(SchemaType::tuple([s(), s()]).closed().build()).build();
    let proxy =
      ["http_proxy", "https_proxy", "all_proxy", "no_proxy"].into_iter().fold(SchemaType::object(), |b, k| b.field(k, s().optional(), false)).field("headers", proxy_headers.optional(), false).build();
    let cache = ["max_entries", "max_bytes", "max_entry_bytes", "max_variants_per_key", "default_ttl_secs"]
      .into_iter()
      .fold(SchemaType::object().field("enabled", SchemaType::boolean().optional(), false).field("shared", SchemaType::boolean().optional(), false), |b, k| b.field(k, u0().optional(), false))
      .build();
    let b = [
      ("base_url", s().optional(), Some("Default base URL for outbound requests")),
      ("headers", headers, Some("Default request headers")),
      ("timeout", u0().optional(), Some("Total request timeout in milliseconds")),
      ("connect_timeout", u0().optional(), Some("TCP connect timeout in milliseconds")),
      ("retry", any().optional(), Some("Retry policy configuration")),
      ("tls", any().optional(), Some("Outbound TLS configuration")),
      ("proxy", proxy.optional(), Some("Outbound proxy configuration")),
      ("cache", cache.optional(), Some("RFC 9111 HTTP response cache configuration")),
      ("block_private_ips", SchemaType::boolean().optional(), Some("SSRF protection blocking private IP ranges")),
      ("allow_loopback", SchemaType::boolean().optional(), Some("Permit requests to loopback addresses")),
      ("https_only", SchemaType::boolean().optional(), Some("Require HTTPS scheme for all outbound requests")),
      ("http_version", SchemaType::one_of(["auto", "http1_only", "http2_only", "http2_prior_knowledge"]).optional(), Some("HTTP protocol version selection policy")),
      ("unix_socket", s().optional(), Some("Unix domain socket path for outbound requests")),
      ("file_root", s().optional(), Some("Confined root directory enabling local file: URL reads")),
      ("allow_data_urls", SchemaType::boolean().optional(), Some("Enable built-in RFC 2397 data: URL handling")),
      ("resolve_overrides", SchemaType::map(SchemaType::array(s()).build()).optional(), Some("Static hostname-to-SocketAddr DNS overrides")),
      ("local_address", s().optional(), Some("Local IP address to bind outbound TCP sockets to")),
      ("tcp_nodelay", SchemaType::boolean().optional(), Some("Enable or disable TCP_NODELAY on outbound TCP sockets")),
      ("tcp_keepalive", any().optional(), Some("OS-level TCP keepalive probe configuration")),
      ("redirect", SchemaType::one_of(["follow", "error", "manual"]).optional(), None),
    ]
    .into_iter()
    .fold(SchemaType::object(), |b, (k, ty, desc)| desc.into_iter().fold(b.field(k, ty, false), cordis_spec::ObjectBuilder::with_description));
    let b = ["auto_decompress", "keep_alive", "capture_trailers", "capture_timing", "expect_continue"].into_iter().fold(b, |b, k| b.field(k, SchemaType::boolean().optional(), false));
    [
      "headers_timeout", "body_timeout", "read_timeout", "max_redirects", "max_body_bytes", "max_decompression_ratio", "pool_idle_timeout", "pool_max_idle_per_host",
      "http2_initial_stream_window_size", "http2_initial_connection_window_size", "http2_max_frame_size", "http2_keep_alive_interval", "expect_continue_timeout",
    ]
    .into_iter()
    .fold(b, |b, k| b.field(k, u0().optional(), false))
    .build()
  });
  &SCHEMA
}
