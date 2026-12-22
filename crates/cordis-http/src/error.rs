//! Structured `HttpError` types with credential-sanitized URLs and `postcard`-serializable metadata.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::body::HttpResponse;
use crate::config::{sanitize_text, sanitize_url};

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

    pub fn is_retryable(self) -> bool {
        matches!(self, Self::Timeout | Self::NetworkError)
    }
}

impl fmt::Display for HttpErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpErrorMeta {
    pub code: Option<HttpErrorCode>,
    pub message: String,
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    pub timeout: Option<u64>,
    pub cause: Option<String>,
}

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
            Some(c) if !c.is_empty() && !self.meta.message.contains(c.as_str()) => {
                write!(f, "{}: {c}", self.meta.message)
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
    fn from_meta(meta: HttpErrorMeta) -> Self {
        Self {
            meta: Box::new(meta),
            response: None,
            cause: None,
        }
    }

    fn simple(code: HttpErrorCode, message: impl Into<String>) -> Self {
        Self::from_meta(HttpErrorMeta {
            code: Some(code),
            message: sanitize_text(&message.into()),
            ..Default::default()
        })
    }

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
            meta: Box::new(HttpErrorMeta {
                code,
                message: sanitize_text(&message.into()),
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
        let st = response.status_text.trim();
        let status_part = if st.is_empty() {
            format!("{}", response.status)
        } else {
            format!("{} {st}", response.status)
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
            ..Default::default()
        }
    }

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

    pub(crate) fn status_error_ref(
        method: Option<&str>,
        url: Option<&str>,
        response: &HttpResponse,
    ) -> Self {
        Self::from_meta(Self::status_error_meta(
            method.map(str::to_owned),
            url,
            response,
        ))
    }

    pub fn timeout(method: impl Into<String>, url: &str, timeout_ms: u64) -> Self {
        let method = method.into();
        let display_url = sanitize_url(url);
        let message = format!("{method} {display_url} timed out after {timeout_ms}ms");
        Self::from_meta(HttpErrorMeta {
            code: Some(HttpErrorCode::Timeout),
            message,
            method: Some(method),
            url: Some(display_url),
            timeout: Some(timeout_ms),
            ..Default::default()
        })
    }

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
                cause: cause_text,
                ..Default::default()
            }),
            response: None,
            cause,
        }
    }

    pub fn config_error(message: impl Into<String>) -> Self {
        Self::simple(HttpErrorCode::ConfigError, message)
    }

    pub fn decode_error(message: impl Into<String>) -> Self {
        Self::simple(HttpErrorCode::DecodeError, message)
    }

    pub fn redirect_error(method: impl Into<String>, url: &str, reason: impl Into<String>) -> Self {
        let method = method.into();
        let display_url = sanitize_url(url);
        let reason = sanitize_text(&reason.into());
        let cause_text = (!reason.is_empty()).then_some(reason);
        let message = match &cause_text {
            Some(c) => format!("{method} {display_url} failed: {c}"),
            None => format!("{method} {display_url} redirect failed"),
        };
        Self::from_meta(HttpErrorMeta {
            code: Some(HttpErrorCode::RedirectError),
            message,
            method: Some(method),
            url: Some(display_url),
            cause: cause_text,
            ..Default::default()
        })
    }

    pub fn invalid_url(message: impl Into<String>) -> Self {
        Self::config_error(message)
    }

    pub fn aborted(reason: impl Into<String>) -> Self {
        Self::simple(HttpErrorCode::Aborted, reason)
    }

    pub fn with_cause<E: std::error::Error + Send + Sync + 'static>(self, err: E) -> Self {
        self.with_cause_arc(Arc::new(err))
    }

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

    pub fn meta(&self) -> &HttpErrorMeta {
        &self.meta
    }
    pub fn code(&self) -> Option<HttpErrorCode> {
        self.meta.code
    }
    pub fn message(&self) -> &str {
        &self.meta.message
    }
    pub fn method(&self) -> Option<&str> {
        self.meta.method.as_deref()
    }
    pub fn url(&self) -> Option<&str> {
        self.meta.url.as_deref()
    }
    pub fn status(&self) -> Option<u16> {
        self.meta.status
    }
    pub fn timeout_ms(&self) -> Option<u64> {
        self.meta.timeout
    }
    pub fn response(&self) -> Option<&HttpResponse> {
        self.response.as_deref()
    }
    pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.cause.as_deref()
    }
}
