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
