use std::collections::BTreeSet;

use cordis_server::http_util::*;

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
