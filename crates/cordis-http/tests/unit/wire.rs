use cordis_http::wire::{
    is_valid_http_field_value, is_valid_http_host, is_valid_http_token, is_valid_request_target,
};

#[test]
fn http_token_accepts_valid_rfc9110_tchars() {
    assert!(is_valid_http_token("GET"));
    assert!(is_valid_http_token("POST"));
    assert!(is_valid_http_token("X-Custom-Header"));
    assert!(is_valid_http_token("aZ09!#$%&'*+-.^_`|~"));
}

#[test]
fn http_token_rejects_empty_whitespace_separators_and_controls() {
    assert!(!is_valid_http_token(""));
    assert!(!is_valid_http_token("GET "));
    assert!(!is_valid_http_token("X-Bad:Name"));
    assert!(!is_valid_http_token("X-Bad\r\nName"));
    assert!(!is_valid_http_token("X-Bad\nName"));
    assert!(!is_valid_http_token("X-Bad\0Name"));
    assert!(!is_valid_http_token("X-Bad\tName"));
    assert!(!is_valid_http_token("X-Bad\x7fName"));
    assert!(!is_valid_http_token("X-Bad/Name"));
    assert!(!is_valid_http_token("X-Ütf8"));
}

#[test]
fn http_field_value_accepts_valid_bytes_and_rejects_controls() {
    assert!(is_valid_http_field_value(""));
    assert!(is_valid_http_field_value("application/json; charset=utf-8"));
    assert!(is_valid_http_field_value("Basic dGVzdA=="));
    assert!(is_valid_http_field_value("a\tb"));
    assert!(is_valid_http_field_value("obs-text-\u{00e9}"));

    assert!(!is_valid_http_field_value("ok\r\nX-Injected: 1"));
    assert!(!is_valid_http_field_value("ok\rX-Injected: 1"));
    assert!(!is_valid_http_field_value("ok\nX-Injected: 1"));
    assert!(!is_valid_http_field_value("ok\0nul"));
    assert!(!is_valid_http_field_value("ctrl\x01byte"));
    assert!(!is_valid_http_field_value("ctrl\x08byte"));
    assert!(!is_valid_http_field_value("ctrl\x0bbyte"));
    assert!(!is_valid_http_field_value("ctrl\x1fbyte"));
    assert!(!is_valid_http_field_value("del\x7fbyte"));
}

#[test]
fn http_host_accepts_hosts_ipv4_ipv6_and_ports() {
    assert!(is_valid_http_host("example.com"));
    assert!(is_valid_http_host("example.com:8080"));
    assert!(is_valid_http_host("127.0.0.1"));
    assert!(is_valid_http_host("127.0.0.1:3128"));
    assert!(is_valid_http_host("::1"));
    assert!(is_valid_http_host("[::1]"));
    assert!(is_valid_http_host("[2001:db8::1]:9443"));
}

#[test]
fn http_host_rejects_injection_and_delimiters() {
    assert!(!is_valid_http_host(""));
    assert!(!is_valid_http_host("[]"));
    assert!(!is_valid_http_host("example.com\r\nX-Injected: 1"));
    assert!(!is_valid_http_host("example.com\nX-Injected: 1"));
    assert!(!is_valid_http_host("example.com\0"));
    assert!(!is_valid_http_host("example.com extra"));
    assert!(!is_valid_http_host("example.com\textra"));
    assert!(!is_valid_http_host("example.com/path"));
    assert!(!is_valid_http_host("example.com?query=1"));
    assert!(!is_valid_http_host("example.com#frag"));
    assert!(!is_valid_http_host("user@example.com"));
    assert!(!is_valid_http_host("example.com\\path"));
    assert!(!is_valid_http_host("example.com\x7f"));
    assert!(!is_valid_http_host("exämple.com"));
}

#[test]
fn request_target_rejects_empty_whitespace_and_controls() {
    assert!(is_valid_request_target("http://example.invalid/hello?x=1"));
    assert!(!is_valid_request_target(""));
    assert!(!is_valid_request_target("http://example.invalid/a b"));
    assert!(!is_valid_request_target("http://example.invalid/\r\n"));
    assert!(!is_valid_request_target("http://example.invalid/\0"));
}
