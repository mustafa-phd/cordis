//! Typed HTTP and server errors.

use std::collections::BTreeMap;
use std::fmt;

use cordis_core::{CoreError, ValidationError};

use crate::protocol::{ErrorEnvelope, RouteOptionValue};

pub const MAX_ERROR_REASON_BYTES: usize = 256;

pub(crate) fn sanitize_error_reason(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len().min(MAX_ERROR_REASON_BYTES));
    let mut pending_space = false;
    let mut truncated = false;
    for ch in reason.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if out.len() + ch.len_utf8() + usize::from(pending_space) > MAX_ERROR_REASON_BYTES {
            truncated = true;
            break;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }
    if truncated {
        let max_prefix = MAX_ERROR_REASON_BYTES.saturating_sub(3);
        while out.len() > max_prefix {
            out.pop();
        }
        while out.ends_with(' ') {
            out.pop();
        }
        out.push_str("...");
    }
    out
}

fn parser_details(kind: impl Into<String>, reason: &str, param: Option<&str>) -> RouteOptionValue {
    let mut map = BTreeMap::from([
        ("kind".to_owned(), RouteOptionValue::String(kind.into())),
        (
            "reason".to_owned(),
            RouteOptionValue::String(sanitize_error_reason(reason)),
        ),
    ]);
    if let Some(name) = param {
        map.insert(
            "param".to_owned(),
            RouteOptionValue::String(name.to_owned()),
        );
    }
    RouteOptionValue::Map(map)
}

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

#[derive(Debug, Clone, PartialEq)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
    pub details: Option<RouteOptionValue>,
    pub headers: Vec<(String, String)>,
}

impl HttpError {
    pub fn new(status: u16, message: Option<impl Into<String>>) -> Self {
        Self {
            status,
            message: message
                .map(Into::into)
                .unwrap_or_else(|| default_status_message(status).to_owned()),
            code: None,
            details: None,
            headers: Vec::new(),
        }
    }

    pub fn payload_too_large() -> Self {
        Self::new(413, Some("Payload Too Large")).with_code("PAYLOAD_TOO_LARGE")
    }

    pub fn invalid_json() -> Self {
        Self::new(400, Some("Invalid JSON body")).with_code("INVALID_JSON")
    }

    pub fn invalid_json_with_details(kind: impl Into<String>, reason: impl AsRef<str>) -> Self {
        Self::invalid_json().with_details(parser_details(kind, reason.as_ref(), None))
    }

    pub fn invalid_form() -> Self {
        Self::new(400, Some("Invalid form body")).with_code("INVALID_FORM")
    }

    pub fn invalid_form_with_details(kind: impl Into<String>, reason: impl AsRef<str>) -> Self {
        Self::invalid_form().with_details(parser_details(kind, reason.as_ref(), None))
    }

    pub fn invalid_query() -> Self {
        Self::new(400, Some("Invalid query parameters")).with_code("INVALID_QUERY")
    }

    pub fn invalid_query_with_details(kind: impl Into<String>, reason: impl AsRef<str>) -> Self {
        Self::invalid_query().with_details(parser_details(kind, reason.as_ref(), None))
    }

    pub fn invalid_params() -> Self {
        Self::new(400, Some("Invalid route parameters")).with_code("INVALID_PARAMS")
    }

    pub fn invalid_params_with_details(
        kind: impl Into<String>,
        reason: impl AsRef<str>,
        param: Option<&str>,
    ) -> Self {
        Self::invalid_params().with_details(parser_details(kind, reason.as_ref(), param))
    }

    pub fn unsupported_media_type() -> Self {
        Self::new(415, Some("Unsupported Media Type")).with_code("UNSUPPORTED_MEDIA_TYPE")
    }

    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    pub fn with_details(mut self, details: RouteOptionValue) -> Self {
        self.details = Some(details);
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn to_envelope(&self) -> ErrorEnvelope {
        ErrorEnvelope {
            status: self.status,
            message: self.message.clone(),
            code: self.code.clone(),
            details: self.details.clone(),
            headers: self.headers.clone(),
        }
    }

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

#[derive(Debug, Clone)]
pub enum ServerError {
    Http(HttpError),
    Validation(ValidationError),
    Internal(String),
    Bind {
        host: String,
        range: String,
        code: String,
        message: String,
    },
    Core(CoreError),
    Postcard(String),
}

impl ServerError {
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}

impl From<HttpError> for ServerError {
    fn from(v: HttpError) -> Self {
        Self::Http(v)
    }
}
impl From<ValidationError> for ServerError {
    fn from(v: ValidationError) -> Self {
        Self::Validation(v)
    }
}
impl From<CoreError> for ServerError {
    fn from(v: CoreError) -> Self {
        match v.into_kind() {
            cordis_core::CoreErrorKind::Validation(err) => Self::Validation(err),
            other => Self::Core(other.into()),
        }
    }
}
impl From<postcard::Error> for ServerError {
    fn from(v: postcard::Error) -> Self {
        Self::Postcard(v.to_string())
    }
}
impl From<std::convert::Infallible> for ServerError {
    fn from(v: std::convert::Infallible) -> Self {
        match v {}
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(e) => e.fmt(f),
            Self::Validation(e) => e.fmt(f),
            Self::Internal(m) | Self::Bind { message: m, .. } => f.write_str(m),
            Self::Core(e) => e.fmt(f),
            Self::Postcard(m) => write!(f, "postcard error: {m}"),
        }
    }
}
impl std::error::Error for ServerError {}
