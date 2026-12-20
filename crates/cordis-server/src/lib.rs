#![forbid(unsafe_code)]

//! Native Rust HTTP and WebSocket server for Cordis built on `ntex::web::HttpServer`.
//!
//! Port of `@cordisjs/server`:
//! - Single catch-all `ntex` service dispatching into dynamic `Arc<RwLock<...>>` HTTP and WebSocket route tables scoped to `cordis-core` fibers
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
pub mod forwarded;
pub mod protocol;
pub mod route;
pub mod wasm;

#[cfg(not(target_arch = "wasm32"))]
pub mod listen;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
#[cfg(not(target_arch = "wasm32"))]
pub mod websocket;

pub use accept::{negotiate_accept, negotiate_accept_all};
pub use body::{
    encode_form_data, parse_form_data, BoxByteStream, FormData, FormEntry, Headers,
    HttpResponseData, Request, Response, TeeBodyStream,
};
pub use error::{default_status_message, HttpError, ServerError};
pub use events::{
    ServerErrorEvent, ServerErrorPayload, ServerRequestEvent, ServerRequestPayload,
    ServerRouteCheckEvent, ServerRouteCheckPayload, ServerRouteRequestEvent,
    ServerRouteRequestPayload, ServerUpgradeEvent, ServerUpgradePayload,
};
#[cfg(not(target_arch = "wasm32"))]
pub use forwarded::evaluate_ntex;
pub use forwarded::{
    evaluate_forwarded, evaluate_forwarded_raw, expand_named_subnet, normalize_ip, parse_ip,
    sanitize_host, sanitize_protocol, Cidr, CompiledTrustProxy, ForwardedEvalResult,
    ForwardedInput, IpParseError, TrustProxy,
};
pub use protocol::{
    BodyLimit, ErrorEnvelope, ForceCloseConnections, RouteDescriptor, RouteKind, RouteOptionValue,
    RouteOptions, RoutePatternDescriptor, ServerConfig, ServerIntercept, WasmRequestEnvelope,
    WasmResponseEnvelope, DEFAULT_BODY_LIMIT, DEFAULT_CLOSE_TIMEOUT_MS,
};
pub use route::{decode_uri_component, is_encoded, CompiledRoute, RouteParams, RoutePath};
pub use wasm::{
    decode_response_envelope, encode_request_envelope, wrap_wasm_handler, WasmPluginHandler,
};

#[cfg(not(target_arch = "wasm32"))]
pub use listen::{bind_port_range, bind_port_range_with, BindError};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{
    HttpMiddleware, HttpRoute, RouteNext, Server, ServerLogger, WsAcceptFn, WsHandler, WsRoute,
};
#[cfg(not(target_arch = "wasm32"))]
pub use websocket::{format_upgrade_rejection, ServerWebSocket, WsMessage, WsReadyState};
