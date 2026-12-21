//! Configuration and validation for `cordis_server::proxy` (zero-regex, `postcard`-serializable).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Errors produced when validating [`ProxyConfig`] or building a [`crate::Policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyError {
    InvalidTarget(String),
    InvalidHeaderName(String),
    ReservedHeaderMapping {
        name: String,
        source: String,
        reserved: String,
    },
    IsolatedCookieMapping {
        name: String,
        source: String,
    },
    Server(String),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget(target) => write!(f, "Invalid proxy target {target:?}"),
            Self::InvalidHeaderName(name) => write!(f, "Invalid header name {name:?}"),
            Self::ReservedHeaderMapping {
                name,
                source,
                reserved,
            } => write!(
                f,
                "Invalid requestHeaders mapping \"{name}\" from \"{source}\": \"{reserved}\" is reserved by the proxy."
            ),
            Self::IsolatedCookieMapping { name, source } => write!(
                f,
                "Invalid requestHeaders mapping \"{name}\" from \"{source}\": isolateOrigin filters the incoming Cookie header."
            ),
            Self::Server(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ProxyError {}

/// Configuration for the `server:proxy` component, serializable via `postcard`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Upstream URL prefix (ending with `/`), scheme (`http:` or `https:`), or `""` for any HTTP(S) URL.
    pub target: String,
    /// Filter incoming `Cookie`, strip `Set-Cookie`/`Clear-Site-Data`, and sandbox upstream responses.
    pub isolate_origin: bool,
    /// Permit private/loopback/link-local/metadata IP targets in `TargetKind::Any` and
    /// `TargetKind::Scheme` modes (default: `false`).
    pub allow_private_targets: bool,
    /// Maps each upstream request header name to the incoming header name to forward from.
    pub request_headers: BTreeMap<String, String>,
}

impl ProxyConfig {
    /// Creates a new [`ProxyConfig`] targeting `target` with default options.
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            isolate_origin: false,
            allow_private_targets: false,
            request_headers: BTreeMap::new(),
        }
    }

    /// Enables or disables `isolate_origin` hardening.
    pub fn with_isolate_origin(mut self, isolate_origin: bool) -> Self {
        self.isolate_origin = isolate_origin;
        self
    }

    /// Enables or disables forwarding to private/internal IP targets in open (`""`) and
    /// scheme-only (`"http:"`/`"https:"`) proxy modes.
    pub fn with_allow_private_targets(mut self, allow_private_targets: bool) -> Self {
        self.allow_private_targets = allow_private_targets;
        self
    }

    /// Adds a `request_headers` mapping (`upstream_name <- incoming_source`).
    pub fn with_request_header(
        mut self,
        name: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        self.request_headers.insert(name.into(), source.into());
        self
    }

    /// Validates `target` and `request_headers` syntax without regexes.
    pub fn validate(&self) -> Result<(), ProxyError> {
        if !is_valid_target(&self.target) {
            return Err(ProxyError::InvalidTarget(self.target.clone()));
        }
        for (name, source) in &self.request_headers {
            if !is_valid_header_name(name) {
                return Err(ProxyError::InvalidHeaderName(name.clone()));
            }
            if !is_valid_header_name(source) {
                return Err(ProxyError::InvalidHeaderName(source.clone()));
            }
        }
        Ok(())
    }

    /// Serializes this config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`ProxyConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

pub use crate::http_util::is_valid_http_token as is_valid_header_name;

/// Validates a proxy `target` without regexes:
/// - `""` (empty string)
/// - `"http:"` or `"https:"` (case-insensitive)
/// - `"http://<authority>/.../"` or `"https://<authority>/.../"` ending with `/`,
///   with non-empty authority and no `?` or `#`.
pub fn is_valid_target(target: &str) -> bool {
    if target.is_empty() {
        return true;
    }
    let lower = target.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http:") {
        r
    } else if let Some(r) = lower.strip_prefix("https:") {
        r
    } else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(after_slashes) = rest.strip_prefix("//") else {
        return false;
    };
    if after_slashes.contains('?') || after_slashes.contains('#') {
        return false;
    }
    let Some(first_slash) = after_slashes.find('/') else {
        return false;
    };
    if first_slash == 0 {
        return false;
    }
    after_slashes.ends_with('/')
}

/// Returns `true` if `s` is a valid RFC 3986 scheme with trailing colon (`[a-z][a-z0-9+.-]*:`).
pub use cordis_http::wire::is_scheme_only;
