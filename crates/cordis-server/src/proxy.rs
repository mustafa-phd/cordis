//! HTTP and WebSocket reverse-proxy middleware (`server:proxy`) for `cordis-server`.
//!
//! Port of `packages/server/proxy/src/index.ts`:
//! - Target prefix, scheme, or open HTTP(S) forwarding with encoded `%2f`/`%5c` escape blocking
//! - Hop-by-hop and reserved header stripping (including `Connection`-listed tokens)
//! - `request_headers` remapping and `isolate_origin` hardening (`Cookie` filtering,
//!   `Set-Cookie`/`Clear-Site-Data` removal, `content-security-policy: sandbox`,
//!   `x-content-type-options: nosniff`)
//! - Atomic live policy swaps without disrupting in-flight requests or open WebSockets
//! - Upstream HTTP error mapping (`504 Gateway Timeout`, `502 Bad Gateway`) without URL leaks
//! - Bidirectional WebSocket relay with close-code sanitization (`1000` or `3000..=4999`)
//! - Zero-regex implementation with binary `postcard` serialization (`wasm32-unknown-unknown` compatible)

pub mod config;
pub mod headers;
pub mod policy;

#[cfg(not(target_arch = "wasm32"))]
pub mod service;

pub use config::{ProxyConfig, ProxyError, is_scheme_only, is_valid_header_name, is_valid_target};
pub use headers::{
    HOP_BY_HOP_HEADERS, RESERVED_REQUEST_HEADERS, RESERVED_RESPONSE_HEADERS, WS_HANDSHAKE_HEADERS,
    filter_response_headers, forward_request_headers, get_blocked_headers, sanitize_ws_close_code,
};
pub use policy::{
    Policy, TargetKind, is_private_ip, is_private_ipv4, is_private_ipv6, replace_encoded_separators,
};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{ProxyHandle, register};
