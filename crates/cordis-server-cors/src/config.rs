//! Portable, `wasm32-unknown-unknown`-compatible CORS configuration, validation,
//! `postcard` binary serialization, and `RouteOptions` metadata helpers.

use std::collections::BTreeMap;
use std::fmt;

use cordis_server::{RouteOptionValue, RouteOptions};
use serde::{Deserialize, Serialize};

/// Metadata key used inside [`RouteOptions::metadata`] for per-route CORS overrides.
pub const ROUTE_OPTION_CORS: &str = "cors";

/// Default HTTP status code returned for CORS preflight responses.
pub const DEFAULT_OPTIONS_SUCCESS_STATUS: u16 = 204;

/// Default allowed HTTP methods for CORS preflight responses.
pub const DEFAULT_CORS_METHODS: &[&str] = &["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"];

/// Errors returned when validating or decoding CORS configurations.
#[derive(Debug)]
pub enum CorsError {
    /// Wildcard origin `*` cannot be combined with `credentials: true`.
    WildcardOriginWithCredentials,
    /// A configured origin, method, or header contains CR, LF, or NUL bytes.
    InvalidHeaderValue,
    /// `options_success_status` is outside `200..=599`.
    InvalidSuccessStatus(u16),
    /// Binary `postcard` serialization or deserialization error.
    Postcard(postcard::Error),
}

impl fmt::Display for CorsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WildcardOriginWithCredentials => write!(
                f,
                "invalid CORS configuration: wildcard origin \"*\" cannot be combined with credentials: true"
            ),
            Self::InvalidHeaderValue => write!(
                f,
                "invalid CORS configuration: header value contains forbidden CR, LF, or NUL bytes"
            ),
            Self::InvalidSuccessStatus(code) => write!(
                f,
                "invalid CORS configuration: options_success_status ({code}) must be in 200..=599"
            ),
            Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
        }
    }
}

impl std::error::Error for CorsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Postcard(err) => Some(err),
            _ => None,
        }
    }
}

impl From<postcard::Error> for CorsError {
    fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
    }
}

/// Returns `true` if `value` contains no CR (`\r`), LF (`\n`), or NUL (`\0`) bytes.
#[inline]
pub fn is_valid_header_value(value: &str) -> bool {
    !value
        .as_bytes()
        .iter()
        .any(|&b| b == b'\r' || b == b'\n' || b == 0)
}

/// Allowed origin rule for [`CorsConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OriginPolicy {
    /// Allow any origin with `Access-Control-Allow-Origin: *` (`"*"` in TypeScript).
    #[default]
    Any,
    /// Reflect the incoming `Origin` header (`true` in TypeScript).
    Reflect,
    /// Disallow all cross-origin requests (`false` in TypeScript).
    Disabled,
    /// Allow a single exact origin string.
    Exact(String),
    /// Allow any origin in the given exact-match list.
    List(Vec<String>),
}

impl OriginPolicy {
    /// Creates an [`OriginPolicy::List`] from string entries.
    pub fn list<I, S>(origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::List(origins.into_iter().map(Into::into).collect())
    }

    /// Returns `true` if this policy represents or contains wildcard `"*"`.
    pub fn has_wildcard(&self) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(s) => s == "*",
            Self::List(items) => items.iter().any(|s| s == "*"),
            Self::Reflect | Self::Disabled => false,
        }
    }

    /// Serializes this policy to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes an [`OriginPolicy`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl From<bool> for OriginPolicy {
    fn from(reflect: bool) -> Self {
        if reflect {
            Self::Reflect
        } else {
            Self::Disabled
        }
    }
}

impl From<&str> for OriginPolicy {
    fn from(origin: &str) -> Self {
        if origin == "*" {
            Self::Any
        } else {
            Self::Exact(origin.to_owned())
        }
    }
}

impl From<String> for OriginPolicy {
    fn from(origin: String) -> Self {
        if origin == "*" {
            Self::Any
        } else {
            Self::Exact(origin)
        }
    }
}

impl From<Vec<String>> for OriginPolicy {
    fn from(origins: Vec<String>) -> Self {
        Self::List(origins)
    }
}

/// Configuration for CORS middleware, serializable via binary `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorsConfig {
    /// Allowed origin(s). Defaults to [`OriginPolicy::Any`] (`"*"`).
    pub origin: OriginPolicy,
    /// Allowed HTTP methods for preflight responses.
    pub methods: Vec<String>,
    /// Allowed request headers for preflight responses.
    /// When `None`, reflects `Access-Control-Request-Headers`.
    pub allowed_headers: Option<Vec<String>>,
    /// Response headers exposed via `Access-Control-Expose-Headers`.
    pub exposed_headers: Vec<String>,
    /// Whether to send `Access-Control-Allow-Credentials: true`.
    /// Cannot be combined with wildcard `*` origin.
    pub credentials: bool,
    /// Preflight cache duration in seconds (`Access-Control-Max-Age`).
    pub max_age: Option<u32>,
    /// HTTP status code returned for preflight responses (default `204`).
    pub options_success_status: u16,
    /// Pass preflight `OPTIONS` requests to downstream handlers (default `false`).
    pub preflight_continue: bool,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            origin: OriginPolicy::Any,
            methods: DEFAULT_CORS_METHODS.iter().map(|&m| m.to_owned()).collect(),
            allowed_headers: None,
            exposed_headers: Vec::new(),
            credentials: false,
            max_age: None,
            options_success_status: DEFAULT_OPTIONS_SUCCESS_STATUS,
            preflight_continue: false,
        }
    }
}

impl CorsConfig {
    /// Creates a new default [`CorsConfig`] (`origin: "*"`, `credentials: false`, status `204`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the [`OriginPolicy`].
    pub fn with_origin(mut self, origin: impl Into<OriginPolicy>) -> Self {
        self.origin = origin.into();
        self
    }

    /// Sets the allowed preflight HTTP methods.
    pub fn with_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.methods = methods.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the explicit allowed preflight request headers.
    pub fn with_allowed_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_headers = Some(headers.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the response headers exposed via `Access-Control-Expose-Headers`.
    pub fn with_exposed_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.exposed_headers = headers.into_iter().map(Into::into).collect();
        self
    }

    /// Enables or disables `Access-Control-Allow-Credentials: true`.
    pub fn with_credentials(mut self, credentials: bool) -> Self {
        self.credentials = credentials;
        self
    }

    /// Sets `Access-Control-Max-Age` in seconds.
    pub fn with_max_age(mut self, max_age: u32) -> Self {
        self.max_age = Some(max_age);
        self
    }

    /// Sets the HTTP status code used for preflight responses.
    pub fn with_options_success_status(mut self, status: u16) -> Self {
        self.options_success_status = status;
        self
    }

    /// Sets whether preflight `OPTIONS` requests pass through to downstream handlers.
    pub fn with_preflight_continue(mut self, preflight_continue: bool) -> Self {
        self.preflight_continue = preflight_continue;
        self
    }

    /// Validates this configuration, rejecting wildcard `*` combined with `credentials: true`,
    /// invalid status codes, and unsafe CR/LF/NUL header bytes.
    pub fn validate(&self) -> Result<(), CorsError> {
        if self.credentials && self.origin.has_wildcard() {
            return Err(CorsError::WildcardOriginWithCredentials);
        }
        if !(200..=599).contains(&self.options_success_status) {
            return Err(CorsError::InvalidSuccessStatus(self.options_success_status));
        }
        match &self.origin {
            OriginPolicy::Exact(s) => {
                if !is_valid_header_value(s) {
                    return Err(CorsError::InvalidHeaderValue);
                }
            }
            OriginPolicy::List(items) => {
                if items.iter().any(|s| !is_valid_header_value(s)) {
                    return Err(CorsError::InvalidHeaderValue);
                }
            }
            OriginPolicy::Any | OriginPolicy::Reflect | OriginPolicy::Disabled => {}
        }
        if self.methods.iter().any(|m| !is_valid_header_value(m)) {
            return Err(CorsError::InvalidHeaderValue);
        }
        if let Some(ref headers) = self.allowed_headers {
            if headers.iter().any(|h| !is_valid_header_value(h)) {
                return Err(CorsError::InvalidHeaderValue);
            }
        }
        if self
            .exposed_headers
            .iter()
            .any(|h| !is_valid_header_value(h))
        {
            return Err(CorsError::InvalidHeaderValue);
        }
        Ok(())
    }

    /// Serializes this config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`CorsConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }

    fn to_route_option_value(&self) -> RouteOptionValue {
        let mut map = BTreeMap::new();
        let origin_val = match &self.origin {
            OriginPolicy::Any => RouteOptionValue::String("*".to_owned()),
            OriginPolicy::Reflect => RouteOptionValue::Bool(true),
            OriginPolicy::Disabled => RouteOptionValue::Bool(false),
            OriginPolicy::Exact(s) => RouteOptionValue::String(s.clone()),
            OriginPolicy::List(items) => RouteOptionValue::Array(
                items
                    .iter()
                    .map(|s| RouteOptionValue::String(s.clone()))
                    .collect(),
            ),
        };
        map.insert("origin".to_owned(), origin_val);
        map.insert(
            "methods".to_owned(),
            RouteOptionValue::Array(
                self.methods
                    .iter()
                    .map(|m| RouteOptionValue::String(m.clone()))
                    .collect(),
            ),
        );
        if let Some(ref allowed) = self.allowed_headers {
            map.insert(
                "allowedHeaders".to_owned(),
                RouteOptionValue::Array(
                    allowed
                        .iter()
                        .map(|h| RouteOptionValue::String(h.clone()))
                        .collect(),
                ),
            );
        }
        if !self.exposed_headers.is_empty() {
            map.insert(
                "exposedHeaders".to_owned(),
                RouteOptionValue::Array(
                    self.exposed_headers
                        .iter()
                        .map(|h| RouteOptionValue::String(h.clone()))
                        .collect(),
                ),
            );
        }
        map.insert(
            "credentials".to_owned(),
            RouteOptionValue::Bool(self.credentials),
        );
        if let Some(max_age) = self.max_age {
            map.insert("maxAge".to_owned(), RouteOptionValue::Int(max_age as i64));
        }
        map.insert(
            "optionsSuccessStatus".to_owned(),
            RouteOptionValue::Int(self.options_success_status as i64),
        );
        map.insert(
            "preflightContinue".to_owned(),
            RouteOptionValue::Bool(self.preflight_continue),
        );
        RouteOptionValue::Map(map)
    }

    fn from_route_option_map(map: &BTreeMap<String, RouteOptionValue>) -> Self {
        let mut cfg = Self::default();
        if let Some(origin) = map.get("origin") {
            match origin {
                RouteOptionValue::Bool(b) => cfg.origin = OriginPolicy::from(*b),
                RouteOptionValue::String(s) => cfg.origin = OriginPolicy::from(s.as_str()),
                RouteOptionValue::Array(items) => {
                    let list = items
                        .iter()
                        .filter_map(|v| match v {
                            RouteOptionValue::String(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect();
                    cfg.origin = OriginPolicy::List(list);
                }
                _ => {}
            }
        }
        if let Some(RouteOptionValue::Array(items)) = map.get("methods") {
            cfg.methods = items
                .iter()
                .filter_map(|v| match v {
                    RouteOptionValue::String(s) => Some(s.clone()),
                    _ => None,
                })
                .collect();
        }
        if let Some(RouteOptionValue::Array(items)) = map.get("allowedHeaders") {
            cfg.allowed_headers = Some(
                items
                    .iter()
                    .filter_map(|v| match v {
                        RouteOptionValue::String(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
            );
        }
        if let Some(RouteOptionValue::Array(items)) = map.get("exposedHeaders") {
            cfg.exposed_headers = items
                .iter()
                .filter_map(|v| match v {
                    RouteOptionValue::String(s) => Some(s.clone()),
                    _ => None,
                })
                .collect();
        }
        if let Some(RouteOptionValue::Bool(b)) = map.get("credentials") {
            cfg.credentials = *b;
        }
        if let Some(RouteOptionValue::Int(n)) = map.get("maxAge") {
            if *n >= 0 && *n <= u32::MAX as i64 {
                cfg.max_age = Some(*n as u32);
            }
        }
        if let Some(RouteOptionValue::Int(n)) = map.get("optionsSuccessStatus") {
            if (200..=599).contains(n) {
                cfg.options_success_status = *n as u16;
            }
        }
        if let Some(RouteOptionValue::Bool(b)) = map.get("preflightContinue") {
            cfg.preflight_continue = *b;
        }
        cfg
    }
}

/// Per-route CORS override stored in [`RouteOptions::metadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CorsRouteOverride {
    /// Disable CORS on this route (`cors: false`).
    Disabled,
    /// Use the plugin default CORS config (`cors: true`).
    Inherit,
    /// Override with a route-specific [`CorsConfig`].
    Custom(CorsConfig),
}

impl CorsRouteOverride {
    /// Attaches this override to an existing [`RouteOptions`].
    pub fn apply_to(options: RouteOptions, override_rule: impl Into<Self>) -> RouteOptions {
        let value = match override_rule.into() {
            Self::Disabled => RouteOptionValue::Bool(false),
            Self::Inherit => RouteOptionValue::Bool(true),
            Self::Custom(cfg) => cfg.to_route_option_value(),
        };
        options.with_meta(ROUTE_OPTION_CORS, value)
    }

    /// Extracts a [`CorsRouteOverride`] from [`RouteOptions::metadata`], if present.
    pub fn extract(options: &RouteOptions) -> Option<Self> {
        match options.metadata.get(ROUTE_OPTION_CORS)? {
            RouteOptionValue::Bool(false) => Some(Self::Disabled),
            RouteOptionValue::Bool(true) => Some(Self::Inherit),
            RouteOptionValue::Map(map) => {
                Some(Self::Custom(CorsConfig::from_route_option_map(map)))
            }
            _ => None,
        }
    }

    /// Serializes this route override to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes a [`CorsRouteOverride`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl From<bool> for CorsRouteOverride {
    fn from(enabled: bool) -> Self {
        if enabled {
            Self::Inherit
        } else {
            Self::Disabled
        }
    }
}

impl From<CorsConfig> for CorsRouteOverride {
    fn from(config: CorsConfig) -> Self {
        Self::Custom(config)
    }
}
