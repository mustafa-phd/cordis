use std::sync::Arc;

use cordis_http::config::{from_postcard_bytes, to_postcard_bytes};
use cordis_http::{HttpError, HttpErrorCode, HttpErrorMeta};

#[test]
fn error_code_as_str_and_retryability() {
    assert_eq!(HttpErrorCode::Timeout.as_str(), "TIMEOUT");
    assert_eq!(HttpErrorCode::StatusError.as_str(), "STATUS_ERROR");
    assert_eq!(HttpErrorCode::NetworkError.as_str(), "NETWORK_ERROR");
    assert_eq!(HttpErrorCode::ConfigError.as_str(), "CONFIG_ERROR");
    assert_eq!(HttpErrorCode::DecodeError.as_str(), "DECODE_ERROR");
    assert_eq!(HttpErrorCode::RedirectError.as_str(), "REDIRECT_ERROR");
    assert_eq!(HttpErrorCode::Aborted.as_str(), "ABORTED");

    assert!(HttpErrorCode::Timeout.is_retryable());
    assert!(HttpErrorCode::NetworkError.is_retryable());
    assert!(!HttpErrorCode::StatusError.is_retryable());
    assert!(!HttpErrorCode::ConfigError.is_retryable());
    assert!(!HttpErrorCode::DecodeError.is_retryable());
    assert!(!HttpErrorCode::RedirectError.is_retryable());
    assert!(!HttpErrorCode::Aborted.is_retryable());
}

#[test]
fn network_error_display_and_postcard_preserve_sanitized_url() {
    let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
    let err = HttpError::network(
        "GET",
        "https://bob:topsecret@api.example.com/v1",
        "connection refused",
        Some(Arc::new(io_err)),
    );

    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    assert_eq!(err.url(), Some("https://api.example.com/v1"));

    let display = err.to_string();
    assert!(display.contains("https://api.example.com/v1"));
    assert!(!display.contains("bob"));
    assert!(!display.contains("topsecret"));

    let bytes = to_postcard_bytes(err.meta()).unwrap();
    let decoded: HttpErrorMeta = from_postcard_bytes(&bytes).unwrap();
    assert_eq!(&decoded, err.meta());
}

#[test]
fn postcard_round_trip_all_error_codes() {
    let codes = [
        HttpErrorCode::Timeout,
        HttpErrorCode::StatusError,
        HttpErrorCode::NetworkError,
        HttpErrorCode::ConfigError,
        HttpErrorCode::DecodeError,
        HttpErrorCode::RedirectError,
        HttpErrorCode::Aborted,
    ];
    for code in codes {
        let meta = HttpErrorMeta {
            code: Some(code),
            method: Some("GET".to_owned()),
            url: Some("https://example.com/".to_owned()),
            status: None,
            timeout_ms: None,
        };
        let bytes = to_postcard_bytes(&meta).unwrap();
        let back: HttpErrorMeta = from_postcard_bytes(&bytes).unwrap();
        assert_eq!(back, meta);
    }
}

#[test]
fn error_predicates_cover_all_variants_and_none() {
    type Expected = [bool; 8];
    let check = |err: &HttpError, expected: Expected| {
        let actual = [
            err.is_timeout(),
            err.is_status(),
            err.is_redirect(),
            err.is_decode(),
            err.is_network(),
            err.is_config(),
            err.is_aborted(),
            err.is_retryable(),
        ];
        assert_eq!(actual, expected, "predicate mismatch for {:?}", err.code());
    };

    let cases: &[(Option<HttpErrorCode>, Expected)] = &[
        (
            Some(HttpErrorCode::Timeout),
            [true, false, false, false, false, false, false, true],
        ),
        (
            Some(HttpErrorCode::StatusError),
            [false, true, false, false, false, false, false, false],
        ),
        (
            Some(HttpErrorCode::RedirectError),
            [false, false, true, false, false, false, false, false],
        ),
        (
            Some(HttpErrorCode::DecodeError),
            [false, false, false, true, false, false, false, false],
        ),
        (
            Some(HttpErrorCode::NetworkError),
            [false, false, false, false, true, false, false, true],
        ),
        (
            Some(HttpErrorCode::ConfigError),
            [false, false, false, false, false, true, false, false],
        ),
        (
            Some(HttpErrorCode::Aborted),
            [false, false, false, false, false, false, true, false],
        ),
        (
            None,
            [false, false, false, false, false, false, false, false],
        ),
    ];

    for &(code, expected) in cases {
        let err = HttpError::new("test error", code, None, None, None, None, None);
        check(&err, expected);
    }

    // Verify helper constructors set the matching predicate as well
    check(
        &HttpError::timeout("GET", "https://example.com", 500),
        [true, false, false, false, false, false, false, true],
    );
    check(
        &HttpError::status_error("GET", "https://example.com", 502, "Bad Gateway", None),
        [false, true, false, false, false, false, false, false],
    );
    check(
        &HttpError::redirect_error("GET", "https://example.com", "too many redirects"),
        [false, false, true, false, false, false, false, false],
    );
    check(
        &HttpError::decode_error("bad json"),
        [false, false, false, true, false, false, false, false],
    );
    check(
        &HttpError::network("GET", "https://example.com", "reset", None),
        [false, false, false, false, true, false, false, true],
    );
    check(
        &HttpError::config_error("bad header"),
        [false, false, false, false, false, true, false, false],
    );
    check(
        &HttpError::invalid_url("not a url"),
        [false, false, false, false, false, true, false, false],
    );
    check(
        &HttpError::aborted("cancelled"),
        [false, false, false, false, false, false, true, false],
    );
}
