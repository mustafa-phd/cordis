#![forbid(unsafe_code)]

//! Pure-Rust HTTP, WebSocket, SSE, and proxy client service (`std:http`) for Cordis built on `ntex`.
//!
//! Port of `@cordisjs/http`:
//! - `std:http` service on `cordis-core` with `ntex::client::Client` and `ntex::ws::WsClient`
//! - Config/intercept merging, case-insensitive header merging with nullable omission, `baseUrl` & query resolution
//! - `noProxy` host/port/IPv6 matching and `sanitize_url` credential stripping
//! - `HttpError` (`TIMEOUT`, `STATUS_ERROR`, `NETWORK_ERROR`, `CONFIG_ERROR`, `DECODE_ERROR`, `REDIRECT_ERROR`, `ABORTED`) with sanitized URLs, causes, and `postcard`-serializable metadata
//! - `resolve_retry_policy`, `parse_retry_after` (delta-seconds & HTTP-date), and `compute_backoff_delay`
//! - Custom `ntex` `ProxyConnector` supporting HTTP CONNECT tunneling and SOCKS4/4a/5/5h handshakes
//! - 64-entry LRU proxy connector pool with registration-scope eviction
//! - WHATWG `parse_event_stream` SSE parser over `futures-util` streams
//! - `file:` URL handling via `cordis-fs` and `data:` URL decoding as prepended `http/fetch` handlers
//! - Context-scoped `ws()` connections closing automatically with code `1000` on fiber disposal
//! - Binary `postcard` serialization for all internal config, descriptor, error metadata, and SSE types

pub mod body;
pub mod config;
pub mod cookie;
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub mod decompress;
pub mod error;
pub mod event_stream;
pub mod events;
pub mod http_util;
pub mod multipart;
pub mod protocol;
pub mod proxy_pool;
pub mod retry;
pub mod service;
pub mod socks;
pub mod ssrf;
pub mod tls;
pub mod transport;
pub mod wire;

#[cfg(not(target_arch = "wasm32"))]
pub use body::{BodyChunk, BoxChunkStream};
pub use body::{
    BoxByteStream, DecodedValue, HttpRequestMeta, HttpResponse, RequestBody, ResponseBody,
};
pub use bytes::Bytes;
pub use config::{
    CompiledNoProxy, CompiledNoProxyRule, ConfigValidationError, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_DECOMPRESSION_RATIO, DEFAULT_MAX_SSE_EVENT_BYTES, HeaderPatch, HeaderPatchOp,
    HttpConfig, HttpHeaders, HttpIntercept, HttpProxyScope, ProxyDescriptor, ProxyResolver,
    RedirectMode, RequestConfig, ResponseType, RetryConfig, SocksDnsMode, SocksProxyDescriptor,
    SocksVersion, StatusValidator, bypass_proxy, compile_no_proxy, default_port,
    default_validate_status, from_postcard_bytes, http_config_schema, merge_headers,
    normalize_method, resolve_url, sanitize_parsed_url, sanitize_url, to_postcard_bytes,
    validate_http_config, validate_raw_config_json,
};
pub use cookie::{
    CookieStore, DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN, MemoryCookieJar, SameSite,
    StoredCookie, parse_set_cookie,
};
pub use error::{HttpError, HttpErrorCode, HttpErrorMeta};
pub use event_stream::{
    EventStream, ServerSentEvent, parse_event_stream, parse_event_stream_with_limit,
};
pub use events::{
    AbortController, AbortFuture, AbortSignal, AbortSubscription, ClientWebSocket, FetchInit,
    HttpFetchEvent, HttpFetchPayload, HttpWebSocketEvent, HttpWebSocketPayload, WebSocketInit,
    WsHandleBackend, WsMessage, WsOpenInfo, WsReadyFuture,
};
pub use multipart::{MultipartForm, MultipartPart};
pub use protocol::{handle_data_url, handle_file_url};
pub use proxy_pool::{
    LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT, ProxyKey, ProxyScopeKey, proxy_cache_key,
};
pub use retry::{
    DEFAULT_RETRY_BACKOFF_FACTOR, DEFAULT_RETRY_DELAY, DEFAULT_RETRY_JITTER,
    DEFAULT_RETRY_MAX_DELAY, DEFAULT_RETRY_METHODS, DEFAULT_RETRY_STATUS_CODES,
    ResolvedRetryPolicy, compute_backoff_delay, compute_backoff_delay_with_random,
    parse_retry_after, parse_retry_after_at, resolve_retry_policy,
};
pub use service::{DecoderFn, Http, RequestBuilder, WsOpenError};
#[cfg(feature = "socks")]
pub use socks::{
    DEFAULT_SOCKS_PORT, SOCKS_SCHEMES, http_socks_component, register_http_socks,
    resolve_socks_descriptor, resolve_socks_descriptor_with_timeout,
};
#[cfg(not(target_arch = "wasm32"))]
pub use socks::{
    ProxyConnector, ProxyConnectorKind, negotiate_http_connect, negotiate_socks4, negotiate_socks5,
    open_http_connect_stream, open_socks_stream,
};
#[cfg(not(target_arch = "wasm32"))]
pub use ssrf::{
    DEFAULT_ALLOWED_TTL, DEFAULT_BLOCKED_TTL, DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_LOOKUP_TIMEOUT,
    DnsCacheConfig, SsrfDnsCache,
};
pub use ssrf::{
    SsrfError, is_blocked_hostname, is_blocked_ip, is_loopback_ip, is_private_ip, is_private_ipv4,
    is_private_ipv6, normalize_hostname,
};
pub use tls::{ClientIdentity, DEFAULT_TLS_SESSION_CACHE_CAPACITY, HttpTlsConfig};
#[cfg(not(target_arch = "wasm32"))]
pub use tls::{build_rustls_client_config, pq_crypto_provider};
pub use transport::HttpTransport;
#[cfg(not(target_arch = "wasm32"))]
pub use transport::NtexHttpTransport;
#[cfg(target_arch = "wasm32")]
pub use transport::WasmStubTransport;
pub use wire::{
    is_valid_http_field_value, is_valid_http_host, is_valid_http_token, is_valid_request_target,
};
