//! Portable, `wasm32-unknown-unknown`-compatible protocol, configuration,
//! route descriptor, and WASM plugin envelope types serialized with `postcard`.

mod config;
mod error;
mod route;

#[cfg(test)]
mod tests;

pub use config::{
    BodyLimit, CompressionConfig, CompressionEncoding, CompressionOptions, DEFAULT_BODY_LIMIT,
    DEFAULT_CLIENT_REQUEST_TIMEOUT_MS, DEFAULT_CLOSE_TIMEOUT_MS, DEFAULT_COMPRESSION_THRESHOLD,
    DEFAULT_HEALTH_INDICATOR_TIMEOUT_MS, DEFAULT_HEALTH_LIVENESS_PATH,
    DEFAULT_HEALTH_READINESS_PATH, DEFAULT_KEEP_ALIVE_MS, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_REFERRER_POLICY, DEFAULT_REQUEST_ID_HEADER,
    DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_WS_MAX_PAYLOAD, DEFAULT_X_CONTENT_TYPE_OPTIONS,
    DEFAULT_X_FRAME_OPTIONS, ForceCloseConnections, HealthProbeConfig, HealthReport, HealthStatus,
    IndicatorReport, SecurityHeadersConfig, ServerConfig, ServerTlsConfig, WsAcceptOptions,
};
pub(crate) use error::serialize_error_json;
pub use error::{ErrorEnvelope, ErrorFormat, ProblemDetails};
pub use route::{
    HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE, RouteDescriptor, RouteKind,
    RouteOptionValue, RouteOptions, RoutePatternDescriptor, ServerIntercept, WasmRequestEnvelope,
    WasmResponseEnvelope,
};
