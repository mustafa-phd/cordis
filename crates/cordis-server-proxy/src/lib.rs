#![forbid(unsafe_code)]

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

pub use config::{is_scheme_only, is_valid_header_name, is_valid_target, ProxyConfig, ProxyError};
pub use headers::{
    filter_response_headers, forward_request_headers, forward_request_headers_with_forwarded,
    get_blocked_headers, sanitize_ws_close_code, FORWARDED_HEADERS, HOP_BY_HOP_HEADERS,
    RESERVED_REQUEST_HEADERS, RESERVED_RESPONSE_HEADERS, WS_HANDSHAKE_HEADERS,
};
pub use policy::{replace_encoded_separators, Policy, TargetKind};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{register, ProxyHandle};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_validation_accepts_and_rejects() {
        for valid in [
            "",
            "http:",
            "HTTPS:",
            "https://example.com/",
            "https://example.com/api/v1/",
        ] {
            assert!(
                ProxyConfig::new(valid).validate().is_ok(),
                "expected valid target: {valid:?}"
            );
        }
        for invalid in [
            "https://example.com",
            "https://example.com/api/v1",
            "https://example.com/?key=value",
            "https://example.com/#fragment",
            "https:///",
            "file:",
            "file:///",
        ] {
            assert!(
                ProxyConfig::new(invalid).validate().is_err(),
                "expected invalid target: {invalid:?}"
            );
        }
    }

    #[test]
    fn sanitize_ws_close_code_restricts_to_allowed_range() {
        assert_eq!(sanitize_ws_close_code(1000), 1000);
        assert_eq!(sanitize_ws_close_code(1001), 1000);
        assert_eq!(sanitize_ws_close_code(1005), 1000);
        assert_eq!(sanitize_ws_close_code(1006), 1000);
        assert_eq!(sanitize_ws_close_code(1015), 1000);
        assert_eq!(sanitize_ws_close_code(3000), 3000);
        assert_eq!(sanitize_ws_close_code(4999), 4999);
        assert_eq!(sanitize_ws_close_code(5000), 1000);
    }

    #[test]
    fn postcard_roundtrip_config_and_policy() {
        let cfg = ProxyConfig::new("https://example.com/api/")
            .with_isolate_origin(true)
            .with_request_header("Authorization", "X-Upstream-Auth")
            .with_request_header("cookie", "x-upstream-cookie");
        let cfg_bytes = cfg.to_postcard().unwrap();
        let cfg_decoded = ProxyConfig::from_postcard(&cfg_bytes).unwrap();
        assert_eq!(cfg_decoded, cfg);

        let policy = Policy::new(&cfg).unwrap();
        let pol_bytes = policy.to_postcard().unwrap();
        let pol_decoded = Policy::from_postcard(&pol_bytes).unwrap();
        assert_eq!(pol_decoded, policy);
    }
}
