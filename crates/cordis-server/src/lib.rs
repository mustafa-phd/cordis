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
pub mod error;
pub mod events;
pub mod health;
pub mod http_util;
pub mod openapi;
pub mod protocol;
pub mod route;
pub mod schema;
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
#[cfg(feature = "static-files")]
pub mod static_files;

#[cfg(not(target_arch = "wasm32"))]
pub mod compression;
#[cfg(not(target_arch = "wasm32"))]
pub mod listen;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
#[cfg(not(target_arch = "wasm32"))]
pub mod websocket;

pub use bytes::Bytes;

pub use accept::{
    negotiate_accept, negotiate_accept_all, negotiate_encodings, negotiate_encodings_all,
};
pub use body::{
    encode_form_data, parse_form_data, BoxByteStream, FinalizedBody, FormData, FormEntry, Headers,
    HttpResponseData, IncomingBody, Request, Response, TeeBodyStream,
};
pub use error::{default_status_message, HttpError, ServerError};
pub use events::{
    ServerErrorEvent, ServerErrorPayload, ServerRequestEvent, ServerRequestPayload,
    ServerRouteCheckEvent, ServerRouteCheckPayload, ServerRouteRequestEvent,
    ServerRouteRequestPayload, ServerUpgradeEvent, ServerUpgradePayload,
};
pub use health::{encode_health_report, wants_postcard, HealthIndicatorFn, HealthRegistry};
pub use openapi::{
    build_openapi_document_bytes, build_openapi_document_value, schema_type_to_openapi,
    translate_route_pattern, OpenApiInfo,
};
pub use protocol::{
    BodyLimit, CompressionConfig, CompressionEncoding, CompressionOptions, ErrorEnvelope,
    ErrorFormat, ForceCloseConnections, HealthProbeConfig, HealthReport, HealthStatus,
    HttpRequestEnvelope, HttpResponseEnvelope, IndicatorReport, ProblemDetails, RouteDescriptor,
    RouteKind, RouteOptionValue, RouteOptions, RoutePatternDescriptor, SecurityHeadersConfig,
    ServerConfig, ServerIntercept, WasmRequestEnvelope, WasmResponseEnvelope, WsAcceptOptions,
    DEFAULT_BODY_LIMIT, DEFAULT_CLIENT_REQUEST_TIMEOUT_MS, DEFAULT_CLOSE_TIMEOUT_MS,
    DEFAULT_COMPRESSION_THRESHOLD, DEFAULT_HEALTH_INDICATOR_TIMEOUT_MS,
    DEFAULT_HEALTH_LIVENESS_PATH, DEFAULT_HEALTH_READINESS_PATH, DEFAULT_KEEP_ALIVE_MS,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_HEADER_BYTES, DEFAULT_REFERRER_POLICY,
    DEFAULT_REQUEST_ID_HEADER, DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_WS_MAX_PAYLOAD,
    DEFAULT_X_CONTENT_TYPE_OPTIONS, DEFAULT_X_FRAME_OPTIONS, POSTCARD_CONTENT_TYPE,
};
pub use route::{
    decode_uri_component, is_encoded, CompiledRoute, RouteIndex, RouteMatch, RouteParams,
    RoutePath, MAX_COMBINATIONS,
};
pub use schema::{CompiledRouteSchema, ResponseSchema, RouteSchema, SchemaType};
pub use wasm::{
    decode_response_envelope, encode_request_envelope, wrap_async_wasm_handler, wrap_wasm_handler,
    WasmPluginHandler,
};

#[cfg(not(target_arch = "wasm32"))]
pub use listen::{bind_port_range, bind_port_range_with, BindError};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{
    resolve_worker_count, CompiledHooks, ErrorHandler, ErrorLogEntry, HttpMiddleware, HttpRoute,
    MethodNotAllowedHandler, NotFoundHandler, OnErrorHook, OnResponseHook, OnSendHook,
    PreHandlerHook, RequestLogEntry, ResponseHookInfo, RouteGroup, RouteHooks, RouteNext, Server,
    ServerLogger, WsAcceptFn, WsAcceptWithOptionsFn, WsHandler, WsOptionsHandler, WsRoute,
};
#[cfg(not(target_arch = "wasm32"))]
pub use websocket::{
    format_upgrade_rejection, sanitize_ws_accept_headers, ServerWebSocket, WsAssembleError,
    WsConfig, WsMessage, WsMessageAssembler, WsReadyState, WsSendError,
    DEFAULT_WS_SEND_QUEUE_CAPACITY,
};
