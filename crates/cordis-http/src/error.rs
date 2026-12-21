//! Structured `HttpError` types with credential-sanitized URLs and `postcard`-serializable metadata.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::body::HttpResponse;
use crate::config::{sanitize_text, sanitize_url};

/// Error classification code for [`HttpError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HttpErrorCode {
    Timeout,
    StatusError,
    NetworkError,
    ConfigError,
    DecodeError,
    RedirectError,
    Aborted,
}

impl HttpErrorCode {
    /// Returns the canonical uppercase string representation for this error code.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "TIMEOUT",
            Self::StatusError => "STATUS_ERROR",
            Self::NetworkError => "NETWORK_ERROR",
            Self::ConfigError => "CONFIG_ERROR",
            Self::DecodeError => "DECODE_ERROR",
            Self::RedirectError => "REDIRECT_ERROR",
            Self::Aborted => "ABORTED",
        }
    }

    /// Returns `true` if this error code represents a transient failure eligible for automatic retry.
    pub fn is_retryable(self) -> bool {
        matches!(self, Self::Timeout | Self::NetworkError)
    }
}

impl fmt::Display for HttpErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Serializable metadata attached to an [`HttpError`] for binary `postcard` and WASM exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpErrorMeta {
    /// Error classification code, if applicable.
    pub code: Option<HttpErrorCode>,
    /// Human-readable error message with credentials stripped.
    pub message: String,
    /// Normalized HTTP method of the failed request, if known.
    pub method: Option<String>,
    /// Sanitized request URL of the failed request, if known.
    pub url: Option<String>,
    /// Numeric HTTP response status code, if a response was received.
    pub status: Option<u16>,
    /// Configured request timeout in milliseconds, if the request timed out.
    pub timeout: Option<u64>,
    /// Sanitized underlying cause description, if any.
    pub cause: Option<String>,
}

/// Error returned by `Http` on timeouts, transport failures, aborted requests, or rejected statuses.
#[derive(Clone)]
pub struct HttpError {
    meta: Box<HttpErrorMeta>,
    response: Option<Arc<HttpResponse>>,
    cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
}

impl fmt::Debug for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpError")
            .field("code", &self.meta.code)
            .field("message", &self.meta.message)
            .field("method", &self.meta.method)
            .field("url", &self.meta.url)
            .field("status", &self.meta.status)
            .field("timeout", &self.meta.timeout)
            .field("cause", &self.meta.cause)
            .field("has_response", &self.response.is_some())
            .finish()
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.meta.cause {
            Some(cause) if !cause.is_empty() && !self.meta.message.contains(cause.as_str()) => {
                write!(f, "{}: {cause}", self.meta.message)
            }
            _ => f.write_str(&self.meta.message),
        }
    }
}

impl std::error::Error for HttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl HttpError {
    /// Creates a new [`HttpError`], automatically sanitizing any embedded URL credentials.
    pub fn new(
        message: impl Into<String>,
        code: Option<HttpErrorCode>,
        response: Option<HttpResponse>,
        method: Option<String>,
        url: Option<String>,
        status: Option<u16>,
        timeout: Option<u64>,
    ) -> Self {
        let resolved_url = url.map(|u| sanitize_url(&u)).or_else(|| {
            response
                .as_ref()
                .filter(|r| !r.url.is_empty())
                .map(|r| sanitize_url(&r.url))
        });
        let resolved_status = status.or_else(|| response.as_ref().map(|r| r.status));
        let sanitized_message = sanitize_text(&message.into());
        Self {
            meta: Box::new(HttpErrorMeta {
                code,
                message: sanitized_message,
                method,
                url: resolved_url,
                status: resolved_status,
                timeout,
                cause: None,
            }),
            response: response.map(Arc::new),
            cause: None,
        }
    }

    fn status_error_meta(
        method: Option<String>,
        url: Option<&str>,
        response: &HttpResponse,
    ) -> HttpErrorMeta {
        let display_url = url
            .filter(|u| !u.is_empty())
            .map(sanitize_url)
            .or_else(|| (!response.url.is_empty()).then(|| sanitize_url(&response.url)));
        let status_text = response.status_text.trim();
        let status_part = if status_text.is_empty() {
            format!("{}", response.status)
        } else {
            format!("{} {}", response.status, status_text)
        };
        let message = match (&method, &display_url) {
            (Some(m), Some(u)) => format!("{m} {u} failed with status {status_part}"),
            _ => format!("HTTP request failed with status {status_part}"),
        };
        HttpErrorMeta {
            code: Some(HttpErrorCode::StatusError),
            message,
            method,
            url: display_url,
            status: Some(response.status),
            timeout: None,
            cause: None,
        }
    }

    /// Creates a [`HttpErrorCode::StatusError`] formatted to match `@cordisjs/http`.
    pub fn status_error(
        method: Option<String>,
        url: Option<String>,
        response: HttpResponse,
    ) -> Self {
        let meta = Self::status_error_meta(method, url.as_deref(), &response);
        Self {
            meta: Box::new(meta),
            response: Some(Arc::new(response)),
            cause: None,
        }
    }

    /// Creates a [`HttpErrorCode::StatusError`] from a borrowed [`HttpResponse`] without moving it.
    pub(crate) fn status_error_ref(
        method: Option<&str>,
        url: Option<&str>,
        response: &HttpResponse,
    ) -> Self {
        let meta = Self::status_error_meta(method.map(str::to_owned), url, response);
        Self {
            meta: Box::new(meta),
            response: None,
            cause: None,
        }
    }

    /// Creates a [`HttpErrorCode::Timeout`] error formatted as `{method} {url} timed out after {timeout}ms`.
    pub fn timeout(method: impl Into<String>, url: &str, timeout_ms: u64) -> Self {
        let method = method.into();
        let display_url = sanitize_url(url);
        let message = format!("{method} {display_url} timed out after {timeout_ms}ms");
        Self {
            meta: Box::new(HttpErrorMeta {
                code: Some(HttpErrorCode::Timeout),
                message,
                method: Some(method),
                url: Some(display_url),
                status: None,
                timeout: Some(timeout_ms),
                cause: None,
            }),
            response: None,
            cause: None,
        }
    }

    /// Creates a [`HttpErrorCode::NetworkError`] formatted as `{method} {url} failed` (with sanitized cause when present).
    pub fn network(
        method: impl Into<String>,
        url: &str,
        cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        let method = method.into();
        let display_url = sanitize_url(url);
        let cause_text = cause
            .as_ref()
            .map(|c| sanitize_text(&c.to_string()))
            .filter(|c| !c.is_empty());
        let message = match &cause_text {
            Some(c) => format!("{method} {display_url} failed: {c}"),
            None => format!("{method} {display_url} failed"),
        };
        Self {
            meta: Box::new(HttpErrorMeta {
                code: Some(HttpErrorCode::NetworkError),
                message,
                method: Some(method),
                url: Some(display_url),
                status: None,
                timeout: None,
                cause: cause_text,
            }),
            response: None,
            cause,
        }
    }

    /// Creates a non-retryable [`HttpErrorCode::ConfigError`] with sanitized diagnostic text.
    pub fn config_error(message: impl Into<String>) -> Self {
        Self {
            meta: Box::new(HttpErrorMeta {
                code: Some(HttpErrorCode::ConfigError),
                message: sanitize_text(&message.into()),
                method: None,
                url: None,
                status: None,
                timeout: None,
                cause: None,
            }),
            response: None,
            cause: None,
        }
    }

    /// Creates a non-retryable [`HttpErrorCode::DecodeError`] with sanitized diagnostic text.
    pub fn decode_error(message: impl Into<String>) -> Self {
        Self {
            meta: Box::new(HttpErrorMeta {
                code: Some(HttpErrorCode::DecodeError),
                message: sanitize_text(&message.into()),
                method: None,
                url: None,
                status: None,
                timeout: None,
                cause: None,
            }),
            response: None,
            cause: None,
        }
    }

    /// Creates a non-retryable [`HttpErrorCode::RedirectError`] with sanitized URL and reason text.
    pub fn redirect_error(method: impl Into<String>, url: &str, reason: impl Into<String>) -> Self {
        let method = method.into();
        let display_url = sanitize_url(url);
        let sanitized_reason = sanitize_text(&reason.into());
        let cause_text = (!sanitized_reason.is_empty()).then_some(sanitized_reason);
        let message = match &cause_text {
            Some(c) => format!("{method} {display_url} failed: {c}"),
            None => format!("{method} {display_url} redirect failed"),
        };
        Self {
            meta: Box::new(HttpErrorMeta {
                code: Some(HttpErrorCode::RedirectError),
                message,
                method: Some(method),
                url: Some(display_url),
                status: None,
                timeout: None,
                cause: cause_text,
            }),
            response: None,
            cause: None,
        }
    }

    /// Creates an invalid URL or configuration error classified as non-retryable [`HttpErrorCode::ConfigError`].
    pub fn invalid_url(message: impl Into<String>) -> Self {
        Self::config_error(message)
    }

    /// Creates a non-retryable [`HttpErrorCode::Aborted`] error representing caller abort cancellation.
    pub fn aborted(reason: impl Into<String>) -> Self {
        Self {
            meta: Box::new(HttpErrorMeta {
                code: Some(HttpErrorCode::Aborted),
                message: sanitize_text(&reason.into()),
                method: None,
                url: None,
                status: None,
                timeout: None,
                cause: None,
            }),
            response: None,
            cause: None,
        }
    }

    /// Attaches an underlying cause error and records its sanitized text in [`HttpErrorMeta::cause`].
    pub fn with_cause<E>(mut self, err: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let sanitized = sanitize_text(&err.to_string());
        if !sanitized.is_empty() {
            self.meta.cause = Some(sanitized);
        }
        self.cause = Some(Arc::new(err));
        self
    }

    /// Attaches a shared cause error and records its sanitized text in [`HttpErrorMeta::cause`].
    pub fn with_cause_arc(
        mut self,
        err: Arc<dyn std::error::Error + Send + Sync + 'static>,
    ) -> Self {
        let sanitized = sanitize_text(&err.to_string());
        if !sanitized.is_empty() {
            self.meta.cause = Some(sanitized);
        }
        self.cause = Some(err);
        self
    }

    /// Returns the serializable error metadata.
    pub fn meta(&self) -> &HttpErrorMeta {
        &self.meta
    }

    /// Returns the error classification code, if any.
    pub fn code(&self) -> Option<HttpErrorCode> {
        self.meta.code
    }

    /// Returns the sanitized error message.
    pub fn message(&self) -> &str {
        &self.meta.message
    }

    /// Returns the normalized HTTP method, if known.
    pub fn method(&self) -> Option<&str> {
        self.meta.method.as_deref()
    }

    /// Returns the sanitized URL, if known.
    pub fn url(&self) -> Option<&str> {
        self.meta.url.as_deref()
    }

    /// Returns the HTTP status code, if a response was received.
    pub fn status(&self) -> Option<u16> {
        self.meta.status
    }

    /// Returns the timeout duration in ms, if timed out.
    pub fn timeout_ms(&self) -> Option<u64> {
        self.meta.timeout
    }

    /// Returns the associated response, if any.
    pub fn response(&self) -> Option<&HttpResponse> {
        self.response.as_deref()
    }

    /// Returns the underlying cause, if any.
    pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.cause.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{from_postcard_bytes, to_postcard_bytes};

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
        assert!(
            debug.contains("cause: Some(\"failed to dial http://proxy.internal:8080/tunnel\")")
        );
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
}
