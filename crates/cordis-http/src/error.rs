//! Structured `HttpError` types with credential-sanitized URLs and `postcard`-serializable metadata.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::body::HttpResponse;
use crate::config::sanitize_url;

/// Error classification code for [`HttpError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HttpErrorCode {
    Timeout,
    StatusError,
    NetworkError,
}

impl HttpErrorCode {
    /// Returns the canonical uppercase string representation (`TIMEOUT`, `STATUS_ERROR`, `NETWORK_ERROR`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "TIMEOUT",
            Self::StatusError => "STATUS_ERROR",
            Self::NetworkError => "NETWORK_ERROR",
        }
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
}

/// Error returned by `Http` on timeouts, transport failures, aborted requests, or rejected statuses.
#[derive(Clone)]
pub struct HttpError {
    meta: HttpErrorMeta,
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
            .field("has_response", &self.response.is_some())
            .field("has_cause", &self.cause.is_some())
            .finish()
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.meta.message)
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
        Self {
            meta: HttpErrorMeta {
                code,
                message: message.into(),
                method,
                url: resolved_url,
                status: resolved_status,
                timeout,
            },
            response: response.map(Arc::new),
            cause: None,
        }
    }

    /// Creates a [`HttpErrorCode::StatusError`] formatted to match `@cordisjs/http`.
    pub fn status_error(
        method: Option<String>,
        url: Option<String>,
        response: HttpResponse,
    ) -> Self {
        let display_url = url.map(|u| sanitize_url(&u)).or_else(|| {
            if response.url.is_empty() {
                None
            } else {
                Some(sanitize_url(&response.url))
            }
        });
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
        let status = response.status;
        Self {
            meta: HttpErrorMeta {
                code: Some(HttpErrorCode::StatusError),
                message,
                method,
                url: display_url,
                status: Some(status),
                timeout: None,
            },
            response: Some(Arc::new(response)),
            cause: None,
        }
    }

    /// Creates a [`HttpErrorCode::Timeout`] error formatted as `{method} {url} timed out after {timeout}ms`.
    pub fn timeout(method: impl Into<String>, url: &str, timeout_ms: u64) -> Self {
        let method = method.into();
        let display_url = sanitize_url(url);
        let message = format!("{method} {display_url} timed out after {timeout_ms}ms");
        Self {
            meta: HttpErrorMeta {
                code: Some(HttpErrorCode::Timeout),
                message,
                method: Some(method),
                url: Some(display_url),
                status: None,
                timeout: Some(timeout_ms),
            },
            response: None,
            cause: None,
        }
    }

    /// Creates a [`HttpErrorCode::NetworkError`] formatted as `{method} {url} failed`.
    pub fn network(
        method: impl Into<String>,
        url: &str,
        cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        let method = method.into();
        let display_url = sanitize_url(url);
        let message = format!("{method} {display_url} failed");
        Self {
            meta: HttpErrorMeta {
                code: Some(HttpErrorCode::NetworkError),
                message,
                method: Some(method),
                url: Some(display_url),
                status: None,
                timeout: None,
            },
            response: None,
            cause,
        }
    }

    /// Creates an invalid URL or configuration error (without an `HttpErrorCode`).
    pub fn invalid_url(message: impl Into<String>) -> Self {
        Self {
            meta: HttpErrorMeta {
                code: None,
                message: message.into(),
                method: None,
                url: None,
                status: None,
                timeout: None,
            },
            response: None,
            cause: None,
        }
    }

    /// Creates an error representing caller abort cancellation.
    pub fn aborted(reason: impl Into<String>) -> Self {
        Self {
            meta: HttpErrorMeta {
                code: None,
                message: reason.into(),
                method: None,
                url: None,
                status: None,
                timeout: None,
            },
            response: None,
            cause: None,
        }
    }

    /// Attaches an underlying cause error.
    pub fn with_cause<E>(mut self, err: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        self.cause = Some(Arc::new(err));
        self
    }

    /// Attaches a shared cause error.
    pub fn with_cause_arc(
        mut self,
        err: Arc<dyn std::error::Error + Send + Sync + 'static>,
    ) -> Self {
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
