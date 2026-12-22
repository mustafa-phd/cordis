#![forbid(unsafe_code)]

//! Native Rust HTTP and WebSocket server for Cordis built on `ntex::web::HttpServer`.
//!
//! Port of `@cordisjs/server`:
//! - Single catch-all `ntex` service dispatching into copy-on-write `Arc<RouteIndex<...>>` HTTP and WebSocket route snapshots scoped to `cordis-core` fibers
//! - Portable `StringRoutePattern` matching (`path-to-regexp` v8 token semantics, prefix stripping, `decodeURIComponent`)
//! - `405 Method Not Allowed` with `Allow` header, `OPTIONS 204`, and `publicUrl` resolution
//! - `server/route-check` bail and `server/request`, `server/route-request`, `server/error`, and `server/upgrade` cascades on `cordis-core::EventEmitter`
//! - Streaming `bodyLimit` enforcement (`DEFAULT_BODY_LIMIT = 1_048_576`) and header-only `negotiate_accept`
//! - `HttpError`, `ValidationError` (`422`), and fallback `500` error mapping
//! - `port..=max_port` TCP bind retry on `EADDRINUSE`/`EACCES`, pre-accept WebSocket rejection with hop-by-hop header stripping, and graceful keep-alive drain (`DEFAULT_CLOSE_TIMEOUT_MS = 10_000`)
//! - Binary `postcard` + `serde` serialization for internal config, route descriptors, error envelopes, and WASM-only plugin request/response envelopes (`wasm32-unknown-unknown` compatible)

pub mod accept;
pub mod body;
pub mod cookie;
pub mod error;
pub mod events;
pub mod health;
pub mod http_util;
pub mod multipart;
pub mod openapi;
pub mod protocol;
pub mod route;
pub mod schema;
pub mod sse;
pub mod wasm;

#[cfg(feature = "acl")]
pub mod acl;
#[cfg(feature = "cors")]
pub mod cors;
#[cfg(feature = "echo")]
pub mod echo;
#[cfg(feature = "forwarded")]
pub mod forwarded;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(feature = "rate-limit")]
pub mod rate_limit;
#[cfg(feature = "static-files")]
pub mod static_files;

#[cfg(not(target_arch = "wasm32"))]
pub mod compression;
#[cfg(not(target_arch = "wasm32"))]
pub mod inject;
#[cfg(not(target_arch = "wasm32"))]
pub mod listen;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
#[cfg(not(target_arch = "wasm32"))]
pub mod tls;
#[cfg(not(target_arch = "wasm32"))]
pub mod websocket;

pub use bytes::Bytes;

pub use accept::{
    negotiate_accept, negotiate_accept_all, negotiate_encodings, negotiate_encodings_all,
};
#[cfg(not(target_arch = "wasm32"))]
pub use body::{BodyChunk, BoxChunkStream};
pub use body::{
    BoxByteStream, FinalizedBody, Headers, HttpResponseData, IncomingBody, Request, Response,
    TeeBodyStream,
};
pub use cookie::{
    CookieError, CookieOptions, CookieSigner, SameSite, format_clear_cookie, format_set_cookie,
    parse_cookie_header,
};
pub use error::{HttpError, ServerError, default_status_message};
pub use events::{
    ServerErrorEvent, ServerErrorPayload, ServerRequestEvent, ServerRequestPayload,
    ServerRouteCheckEvent, ServerRouteCheckPayload, ServerRouteRequestEvent,
    ServerRouteRequestPayload, ServerUpgradeEvent, ServerUpgradePayload,
};
pub use health::{HealthIndicatorFn, HealthRegistry, encode_health_report, wants_postcard};
pub use http_util::{JsonValue, compute_etag_bytes, is_fresh};
pub use multipart::{
    DEFAULT_MULTIPART_MAX_FILE_BYTES, DEFAULT_MULTIPART_MAX_FILE_PARTS,
    DEFAULT_MULTIPART_MAX_HEADER_BYTES, DEFAULT_MULTIPART_MAX_PARTS,
    DEFAULT_MULTIPART_MAX_TEXT_FIELD_BYTES, DEFAULT_MULTIPART_MAX_TEXT_FIELDS, FormData, FormEntry,
    Multipart, MultipartField, MultipartLimits, encode_form_data, parse_form_data,
};
pub use openapi::{OpenApiInfo, build_openapi_document_bytes, translate_route_pattern};
pub use protocol::{
    BodyLimit, CompressionConfig, CompressionEncoding, CompressionOptions, DEFAULT_BODY_LIMIT,
    DEFAULT_CLIENT_REQUEST_TIMEOUT_MS, DEFAULT_CLOSE_TIMEOUT_MS, DEFAULT_COMPRESSION_THRESHOLD,
    DEFAULT_HEALTH_INDICATOR_TIMEOUT_MS, DEFAULT_HEALTH_LIVENESS_PATH,
    DEFAULT_HEALTH_READINESS_PATH, DEFAULT_KEEP_ALIVE_MS, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_REFERRER_POLICY, DEFAULT_REQUEST_ID_HEADER,
    DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_WS_MAX_PAYLOAD, DEFAULT_X_CONTENT_TYPE_OPTIONS,
    DEFAULT_X_FRAME_OPTIONS, ErrorEnvelope, ErrorFormat, ForceCloseConnections, HealthProbeConfig,
    HealthReport, HealthStatus, HttpRequestEnvelope, HttpResponseEnvelope, IndicatorReport,
    POSTCARD_CONTENT_TYPE, ProblemDetails, RouteDescriptor, RouteKind, RouteOptionValue,
    RouteOptions, RoutePatternDescriptor, SecurityHeadersConfig, ServerConfig, ServerIntercept,
    ServerTlsConfig, WsAcceptOptions,
};
pub use route::{
    CompiledRoute, MAX_COMBINATIONS, RouteIndex, RouteMatch, RouteParams, RoutePath,
    decode_uri_component, is_encoded,
};
pub use schema::{CompiledRouteSchema, ResponseSchema, RouteSchema, SchemaType};
#[cfg(not(target_arch = "wasm32"))]
pub use sse::SseStream;
pub use sse::{
    DEFAULT_SSE_KEEP_ALIVE_INTERVAL, SSE_CONTENT_TYPE, SseError, SseEvent, SseKeepAlive,
};
pub use wasm::{
    WasmPluginHandler, decode_response_envelope, encode_request_envelope, wrap_async_wasm_handler,
    wrap_wasm_handler,
};

#[cfg(not(target_arch = "wasm32"))]
pub use inject::{InjectRequest, InjectResponse};
#[cfg(not(target_arch = "wasm32"))]
pub use listen::{BindError, bind_port_range, bind_port_range_with};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{
    CompiledHooks, ErrorHandler, ErrorLogEntry, HttpMiddleware, HttpRoute, MethodNotAllowedHandler,
    NotFoundHandler, OnErrorHook, OnResponseHook, OnSendHook, PreHandlerHook, RequestLogEntry,
    ResponseHookInfo, RouteGroup, RouteHooks, RouteNext, Server, ServerLogger, WsAcceptFn,
    WsAcceptWithOptionsFn, WsHandler, WsOptionsHandler, WsRoute, resolve_worker_count,
};
#[cfg(not(target_arch = "wasm32"))]
pub use tls::{DEFAULT_SERVER_ALPN, build_ntex_tls_server_config, pq_crypto_provider};
#[cfg(not(target_arch = "wasm32"))]
pub use websocket::{
    DEFAULT_WS_RECV_QUEUE_CAPACITY, DEFAULT_WS_SEND_QUEUE_CAPACITY, ServerWebSocket,
    WsAssembleError, WsConfig, WsMessage, WsMessageAssembler, WsReadyState, WsRecvOverflowPolicy,
    WsSendError, format_upgrade_rejection, sanitize_ws_accept_headers,
};
