//! Typed HTTP and server errors matching `packages/server/core/src/error.ts`.

use std::fmt;

use cordis_core::{CoreError, ValidationError};

use crate::protocol::{ErrorEnvelope, RouteOptionValue};

/// Returns the default HTTP reason phrase for `status`, matching `@cordisjs/server`.
pub fn default_status_message(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a Teapot",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "HTTP Error",
    }
}

/// Typed HTTP error that maps to an HTTP status code, optional headers,
/// a `postcard`-serializable [`ErrorEnvelope`], and a structured external JSON error payload.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
    pub details: Option<RouteOptionValue>,
    pub headers: Vec<(String, String)>,
}

impl HttpError {
    /// Creates a new [`HttpError`] using the default status message if `message` is `None`.
    pub fn new(status: u16, message: Option<impl Into<String>>) -> Self {
        let message = message
            .map(Into::into)
            .unwrap_or_else(|| default_status_message(status).to_owned());
        Self {
            status,
            message,
            code: None,
            details: None,
            headers: Vec::new(),
        }
    }

    /// Creates a `413 Payload Too Large` error with code `PAYLOAD_TOO_LARGE`.
    pub fn payload_too_large() -> Self {
        Self::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE")
    }

    /// Creates a `400 Invalid JSON body` error with code `INVALID_JSON`.
    pub fn invalid_json() -> Self {
        Self::new(400, Some("Invalid JSON body")).with_code("INVALID_JSON")
    }

    /// Creates a `400 Invalid form body` error with code `INVALID_FORM`.
    pub fn invalid_form() -> Self {
        Self::new(400, Some("Invalid form body")).with_code("INVALID_FORM")
    }

    /// Creates a `400 Invalid query parameters` error with code `INVALID_QUERY`.
    pub fn invalid_query() -> Self {
        Self::new(400, Some("Invalid query parameters")).with_code("INVALID_QUERY")
    }

    /// Creates a `400 Invalid route parameters` error with code `INVALID_PARAMS`.
    pub fn invalid_params() -> Self {
        Self::new(400, Some("Invalid route parameters")).with_code("INVALID_PARAMS")
    }

    /// Creates a `415 Unsupported Media Type` error with code `UNSUPPORTED_MEDIA_TYPE`.
    pub fn unsupported_media_type() -> Self {
        Self::new(415, Some("Unsupported Media Type")).with_code("UNSUPPORTED_MEDIA_TYPE")
    }

    /// Attaches a machine-readable error code.
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Attaches structured error details.
    pub fn with_details(mut self, details: RouteOptionValue) -> Self {
        self.details = Some(details);
        self
    }

    /// Appends a response header to include when serializing this error.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Converts this error into a `postcard`-serializable [`ErrorEnvelope`].
    pub fn to_envelope(&self) -> ErrorEnvelope {
        ErrorEnvelope {
            status: self.status,
            message: self.message.clone(),
            code: self.code.clone(),
            details: self.details.clone(),
            headers: self.headers.clone(),
        }
    }

    /// Serializes this error directly to external HTTP `application/json` bytes
    /// without intermediate `serde_json::Value` DOM allocations.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ServerError> {
        crate::protocol::serialize_error_json(
            self.status,
            &self.message,
            self.code.as_deref(),
            self.details.as_ref(),
        )
        .map_err(|err| ServerError::internal(format!("json encode failed: {err}")))
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HttpError {}

/// Unified error type across `cordis-server` operations.
#[derive(Debug, Clone)]
pub enum ServerError {
    /// Typed HTTP error mapped to its status, headers, and JSON body.
    Http(HttpError),
    /// Validation error mapped to HTTP `422` with `{ "issues": [...] }`.
    Validation(ValidationError),
    /// Unexpected internal error mapped to HTTP `500` without leaking details.
    Internal(String),
    /// TCP bind failure across a port or port range.
    Bind {
        host: String,
        range: String,
        code: String,
        message: String,
    },
    /// Error propagated from `cordis-core`.
    Core(CoreError),
    /// Binary `postcard` serialization/deserialization error.
    Postcard(String),
}

impl ServerError {
    /// Creates an unexpected internal error.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}

impl From<HttpError> for ServerError {
    fn from(value: HttpError) -> Self {
        Self::Http(value)
    }
}

impl From<ValidationError> for ServerError {
    fn from(value: ValidationError) -> Self {
        Self::Validation(value)
    }
}

impl From<CoreError> for ServerError {
    fn from(value: CoreError) -> Self {
        match value {
            CoreError::Validation(err) => Self::Validation(err),
            other => Self::Core(other),
        }
    }
}

impl From<postcard::Error> for ServerError {
    fn from(value: postcard::Error) -> Self {
        Self::Postcard(value.to_string())
    }
}

impl From<std::convert::Infallible> for ServerError {
    fn from(value: std::convert::Infallible) -> Self {
        match value {}
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(err) => err.fmt(f),
            Self::Validation(err) => err.fmt(f),
            Self::Internal(msg) => f.write_str(msg),
            Self::Bind { message, .. } => f.write_str(message),
            Self::Core(err) => err.fmt(f),
            Self::Postcard(msg) => write!(f, "postcard error: {msg}"),
        }
    }
}

impl std::error::Error for ServerError {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn http_error_to_json_bytes_matches_to_json_with_nested_details() {
        let mut nested = BTreeMap::new();
        nested.insert("flag".to_owned(), RouteOptionValue::Bool(true));
        nested.insert("count".to_owned(), RouteOptionValue::Int(42));
        nested.insert("ratio".to_owned(), RouteOptionValue::Float(1.5));
        nested.insert("empty".to_owned(), RouteOptionValue::Null);
        nested.insert(
            "items".to_owned(),
            RouteOptionValue::Array(vec![
                RouteOptionValue::String("a".to_owned()),
                RouteOptionValue::Int(2),
            ]),
        );

        let err = HttpError::new(422, Some("invalid payload"))
            .with_details(RouteOptionValue::Map(nested));

        #[cfg(target_arch = "wasm32")]
        use serde_json::json;
        #[cfg(not(target_arch = "wasm32"))]
        use sonic_rs::{JsonValueTrait, json};

        let bytes = err.to_json_bytes().expect("serialization succeeds");
        let parsed: crate::http_util::JsonValue =
            crate::http_util::from_json_slice(&bytes).expect("valid JSON bytes");
        assert_eq!(parsed["status"], 422);
        assert_eq!(parsed["message"], "invalid payload");
        assert!(parsed.get("code").is_none());
        assert_eq!(parsed["details"]["flag"], true);
        assert_eq!(parsed["details"]["count"], 42);
        assert_eq!(parsed["details"]["ratio"], 1.5);
        assert!(parsed["details"]["empty"].is_null());
        assert_eq!(parsed["details"]["items"], json!(["a", 2]));
    }

    #[test]
    fn http_error_to_json_bytes_omits_empty_details() {
        #[cfg(not(target_arch = "wasm32"))]
        use sonic_rs::JsonValueTrait;

        let err = HttpError::new(404, Some("missing"));
        let bytes = err.to_json_bytes().expect("serialization succeeds");
        let parsed: crate::http_util::JsonValue =
            crate::http_util::from_json_slice(&bytes).expect("valid JSON bytes");
        assert_eq!(parsed["status"], 404);
        assert_eq!(parsed["message"], "missing");
        assert!(parsed.get("code").is_none());
        assert!(parsed.get("details").is_none());
    }

    #[test]
    fn http_error_invalid_params_matches_contract() {
        let err = HttpError::invalid_params();
        assert_eq!(err.status, 400);
        assert_eq!(err.message, "Invalid route parameters");
        assert_eq!(err.code.as_deref(), Some("INVALID_PARAMS"));
        assert!(err.details.is_none());
        assert!(err.headers.is_empty());

        let bytes = err.to_json_bytes().expect("serialization succeeds");
        let parsed: crate::http_util::JsonValue =
            crate::http_util::from_json_slice(&bytes).expect("valid JSON bytes");
        assert_eq!(parsed["status"], 400);
        assert_eq!(parsed["message"], "Invalid route parameters");
        assert_eq!(parsed["code"], "INVALID_PARAMS");
    }
}
