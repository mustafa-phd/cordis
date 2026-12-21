//! Shared zero-regex HTTP utilities for `cordis-server`:
//! - RFC 9110 header token & strict control-byte header value validation
//! - Canonical hop-by-hop header list & `Connection` header token parsing
//! - Unified percent-decoding (strict URI component, lenient path, query `+` component)
//! - Direct typed JSON serialization (`sonic-rs` on native targets, `serde_json` on `wasm32`)

pub use cordis_core::http_util::{
    collect_blocked_headers, collect_connection_tokens, decode_percent_lenient,
    decode_percent_strict, decode_query_component, is_valid_header_value, is_valid_http_token,
    HOP_BY_HOP_HEADERS,
};

/// Serializes `value` directly to JSON bytes without intermediate DOM allocations.
///
/// Uses SIMD-accelerated `sonic-rs` on native targets and `serde_json` on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn to_json_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    sonic_rs::to_vec(value).map_err(|err| err.to_string())
}

/// Serializes `value` directly to JSON bytes without intermediate DOM allocations.
#[cfg(target_arch = "wasm32")]
pub(crate) fn to_json_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|err| err.to_string())
}

/// Deserializes `T` directly from JSON UTF-8 bytes without an intermediate `String` copy.
///
/// Uses SIMD-accelerated `sonic-rs` on native targets and `serde_json` on `wasm32`,
/// strictly rejecting invalid UTF-8 byte sequences.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn from_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    sonic_rs::from_slice(bytes).map_err(|err| err.to_string())
}

/// Deserializes `T` directly from JSON UTF-8 bytes without an intermediate `String` copy.
#[cfg(target_arch = "wasm32")]
pub(crate) fn from_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn validates_rfc9110_header_tokens() {
        assert!(is_valid_http_token("x-custom-header"));
        assert!(is_valid_http_token("Content-Type"));
        assert!(!is_valid_http_token(""));
        assert!(!is_valid_http_token("bad header"));
        assert!(!is_valid_http_token("bad:header"));
        assert!(!is_valid_http_token("bad\r\nheader"));
    }

    #[test]
    fn validates_rfc9110_header_values_strictly() {
        assert!(is_valid_header_value("application/json; charset=utf-8"));
        assert!(is_valid_header_value("tab\tallowed"));
        assert!(!is_valid_header_value("has\r\ncrlf"));
        assert!(!is_valid_header_value("has\0nul"));
        assert!(!is_valid_header_value("has\x01soh"));
        assert!(!is_valid_header_value("has\x1fus"));
        assert!(!is_valid_header_value("has\x7fdel"));
    }

    #[test]
    fn collects_connection_tokens_and_hop_by_hop_headers() {
        let mut tokens = BTreeSet::new();
        collect_connection_tokens("keep-alive, X-Custom-Hop, ", &mut tokens);
        collect_connection_tokens("x-second-hop", &mut tokens);
        assert!(tokens.contains("keep-alive"));
        assert!(tokens.contains("x-custom-hop"));
        assert!(tokens.contains("x-second-hop"));
        assert!(!tokens.contains("x-other"));

        let headers = [
            ("Connection", "keep-alive, X-Custom-Hop, "),
            ("connection", "x-second-hop"),
            ("X-Other", "value"),
        ];
        let blocked = collect_blocked_headers(headers.iter().copied(), HOP_BY_HOP_HEADERS);
        assert!(blocked.contains("transfer-encoding"));
        assert!(blocked.contains("x-custom-hop"));
        assert!(blocked.contains("x-second-hop"));
        assert!(!blocked.contains("x-other"));
    }

    #[test]
    fn percent_decoding_variants_preserve_semantics() {
        assert_eq!(
            decode_percent_strict("hello%20world").unwrap(),
            "hello world"
        );
        assert_eq!(decode_percent_strict("a+b").unwrap(), "a+b");
        assert!(decode_percent_strict("%ZZ").is_none());
        assert!(decode_percent_strict("%C3%28").is_none());

        assert_eq!(decode_percent_lenient("hello%20world"), "hello world");
        assert_eq!(decode_percent_lenient("a+b"), "a+b");
        assert_eq!(decode_percent_lenient("%C3%28"), "%C3%28");

        assert_eq!(decode_query_component("a+b%20c"), "a b c");
    }
}
