use std::sync::Arc;

use cordis_http::config::{from_postcard_bytes, to_postcard_bytes};
use cordis_http::error::{HttpError, HttpErrorCode, HttpErrorMeta};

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
fn network_error_display_debug_and_postcard_preserve_sanitized_cause() {
    let io_err = std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "failed to dial http://alice:s3cr3t@proxy.internal:8080/tunnel",
    );
    let err = HttpError::network(
        "GET",
        "https://bob:topsecret@api.example.com/v1",
        Some(Arc::new(io_err)),
    );

    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    assert_eq!(err.url(), Some("https://api.example.com/v1"));
    assert_eq!(
        err.meta().cause.as_deref(),
        Some("failed to dial http://proxy.internal:8080/tunnel")
    );

    let display = err.to_string();
    assert!(display.contains("GET https://api.example.com/v1 failed"));
    assert!(display.contains("failed to dial http://proxy.internal:8080/tunnel"));
    assert!(!display.contains("alice"));
    assert!(!display.contains("s3cr3t"));
    assert!(!display.contains("bob"));
    assert!(!display.contains("topsecret"));

    let debug = format!("{err:?}");
    assert!(debug.contains("cause: Some(\"failed to dial http://proxy.internal:8080/tunnel\")"));
    assert!(!debug.contains("has_cause"));
    assert!(!debug.contains("s3cr3t"));
    assert!(!debug.contains("topsecret"));

    let bytes = to_postcard_bytes(err.meta()).unwrap();
    let decoded: HttpErrorMeta = from_postcard_bytes(&bytes).unwrap();
    assert_eq!(&decoded, err.meta());
    assert_eq!(
        decoded.cause.as_deref(),
        Some("failed to dial http://proxy.internal:8080/tunnel")
    );
}

#[test]
fn with_cause_updates_meta_and_display_without_leaking_credentials() {
    let err = HttpError::config_error("proxy setup failed").with_cause(std::io::Error::other(
        "cannot parse http://user:pass@bad:99999/path",
    ));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(
        err.meta().cause.as_deref(),
        Some("cannot parse http://bad:99999/path")
    );
    let display = err.to_string();
    assert!(display.contains("proxy setup failed"));
    assert!(display.contains("cannot parse http://bad:99999/path"));
    assert!(!display.contains("user:pass"));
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
            message: format!("error {code}"),
            method: Some("GET".to_owned()),
            url: Some("https://example.com/".to_owned()),
            status: None,
            timeout: None,
            cause: Some(format!("cause for {code}")),
        };
        let bytes = to_postcard_bytes(&meta).unwrap();
        let back: HttpErrorMeta = from_postcard_bytes(&bytes).unwrap();
        assert_eq!(back, meta);
    }
}
