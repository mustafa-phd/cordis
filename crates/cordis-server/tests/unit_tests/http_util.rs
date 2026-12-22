use std::borrow::Cow;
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
fn sanitizes_rfc9110_header_values_with_borrowed_fast_path() {
    assert!(matches!(
        sanitize_header_value("application/json;\tcharset=utf-8"),
        Cow::Borrowed("application/json;\tcharset=utf-8")
    ));
    assert!(matches!(
        sanitize_header_value("café\tOK"),
        Cow::Borrowed("café\tOK")
    ));

    let dirty = "a\x00b\x01c\x08d\te\x0af\x0dg\x1fh\x7fi";
    let clean = sanitize_header_value(dirty);
    assert!(matches!(clean, Cow::Owned(_)));
    assert_eq!(clean.as_ref(), "abcd\tefghi");
    assert!(is_valid_header_value(&clean));

    // Every forbidden ASCII control byte (0x00..=0x08, 0x0A..=0x1F, 0x7F) is stripped
    let all_ascii: String = (0u8..=0x7f).map(char::from).collect();
    let sanitized_ascii = sanitize_header_value(&all_ascii);
    assert!(is_valid_header_value(&sanitized_ascii));
    assert_eq!(sanitized_ascii.len(), 1 + (0x7e - 0x20 + 1)); // HTAB + printable ASCII
    assert!(sanitized_ascii.starts_with('\t'));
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

#[test]
fn encode_uri_component_matches_javascript_spec_across_all_ascii_and_utf8() {
    let unescaped = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()";
    assert_eq!(encode_uri_component(unescaped), unescaped);

    // Exhaustively verify all 128 ASCII code points
    for b in 0u8..=0x7f {
        let buf = [b];
        let s = std::str::from_utf8(&buf).unwrap();
        let encoded = encode_uri_component(s);
        let expected_safe = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if expected_safe {
            assert_eq!(encoded, s, "ASCII byte {b:#04x} must stay unencoded");
        } else {
            assert_eq!(
                encoded,
                format!("%{b:02X}"),
                "ASCII byte {b:#04x} must be uppercase percent-encoded"
            );
        }
    }

    // Multibyte UTF-8 and reserved URI delimiters
    assert_eq!(
        encode_uri_component("hello world/a?b=c&d#e"),
        "hello%20world%2Fa%3Fb%3Dc%26d%23e"
    );
    assert_eq!(encode_uri_component("café 🚀"), "caf%C3%A9%20%F0%9F%9A%80");
    assert_eq!(encode_uri_component(""), "");
}

#[test]
fn http_date_format_and_parse_cover_rfc9110_leap_years_and_invalid_inputs() {
    // Epoch & RFC 9110 example
    assert_eq!(
        format_http_date(0).as_deref(),
        Some("Thu, 01 Jan 1970 00:00:00 GMT")
    );
    assert_eq!(
        format_http_date(784_111_777).as_deref(),
        Some("Sun, 06 Nov 1994 08:49:37 GMT")
    );

    // IMF-fixdate, RFC 850, and asctime parsing
    assert_eq!(
        parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
        Some(784_111_777)
    );
    assert_eq!(
        parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
        Some(784_111_777)
    );
    assert_eq!(
        parse_http_date("Sun Nov  6 08:49:37 1994"),
        Some(784_111_777)
    );

    // Leap-year round-trips (2000 and 2024)
    for (ts, expected) in [
        (951_825_600u64, "Tue, 29 Feb 2000 12:00:00 GMT"),
        (1_709_164_800u64, "Thu, 29 Feb 2024 00:00:00 GMT"),
        (1_735_689_599u64, "Tue, 31 Dec 2024 23:59:59 GMT"),
    ] {
        let formatted = format_http_date(ts).expect("valid timestamp");
        assert_eq!(formatted, expected);
        assert_eq!(parse_http_date(&formatted), Some(ts as i64));
    }

    // Invalid dates rejected
    assert_eq!(parse_http_date("Thu, 29 Feb 1900 00:00:00 GMT"), None);
    assert_eq!(parse_http_date("Wed, 29 Feb 2023 00:00:00 GMT"), None);
    assert_eq!(parse_http_date("Sun, 31 Apr 1994 08:49:37 GMT"), None);
    assert_eq!(parse_http_date("Sun, 06 Nov 1994 24:00:00 GMT"), None);
    assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 UTC"), None);
    assert_eq!(parse_http_date("invalid"), None);

    // Year > 9999 returns None from format_http_date
    assert_eq!(format_http_date(u64::MAX), None);
}
