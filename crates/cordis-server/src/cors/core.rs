//! Portable, zero-regex, `wasm32-unknown-unknown`-compatible CORS evaluation engine.

use std::collections::HashSet;

use super::config::{CorsConfig, CorsError, OriginPolicy, is_valid_header_value};

/// Trim ASCII space (`0x20`) and horizontal tab (`0x09`) bytes from both ends.
#[inline]
fn trim_ascii_ws(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && (bytes[start] == b' ' || bytes[start] == b'\t') {
        start += 1;
    }
    while end > start && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
        end -= 1;
    }
    &s[start..end]
}

/// Merges `additions` into an existing comma-separated `Vary` header value without
/// duplicates (ASCII case-insensitive) and without regular expressions.
///
/// Preserves `"*"` if already present in `existing` or `additions`.
pub fn merge_vary(existing: Option<&str>, additions: &[&str]) -> Option<String> {
    if additions.is_empty() {
        return existing.map(str::to_owned);
    }

    let mut tokens: Vec<&str> = Vec::with_capacity(additions.len() + 2);
    let mut seen: Vec<String> = Vec::with_capacity(additions.len() + 2);

    if let Some(raw) = existing {
        for part in raw.split(',') {
            let token = trim_ascii_ws(part);
            if token.is_empty() {
                continue;
            }
            if token == "*" {
                return Some("*".to_owned());
            }
            let lower = token.to_ascii_lowercase();
            if !seen.contains(&lower) {
                seen.push(lower);
                tokens.push(token);
            }
        }
    }

    for &add in additions {
        let token = trim_ascii_ws(add);
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            return Some("*".to_owned());
        }
        let lower = token.to_ascii_lowercase();
        if !seen.contains(&lower) {
            seen.push(lower);
            tokens.push(token);
        }
    }

    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(", "))
    }
}

/// Incoming request metadata needed for CORS evaluation.
#[derive(Debug, Clone, Copy)]
pub struct CorsRequestInfo<'a> {
    pub method: &'a str,
    pub origin: Option<&'a str>,
    pub request_method: Option<&'a str>,
    pub request_headers: Option<&'a str>,
}

/// Result of evaluating a request against a [`CompiledCorsPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsDecision {
    /// Cross-origin preflight `OPTIONS` response decision.
    Preflight {
        status: u16,
        headers: Vec<(&'static str, String)>,
        vary: Vec<&'static str>,
        pass_through: bool,
    },
    /// Actual (non-preflight) response header decision.
    Actual {
        headers: Vec<(&'static str, String)>,
        vary: Vec<&'static str>,
    },
}

#[derive(Debug, Clone)]
enum CompiledOrigin {
    Wildcard,
    Reflect,
    Disabled,
    Exact(String),
    Set(HashSet<String>),
}

/// Validated, pre-formatted CORS policy for fast zero-regex per-request evaluation.
#[derive(Debug, Clone)]
pub struct CompiledCorsPolicy {
    origin: CompiledOrigin,
    methods_header: String,
    allowed_headers_header: Option<String>,
    exposed_headers_header: Option<String>,
    credentials: bool,
    max_age_header: Option<String>,
    options_success_status: u16,
    preflight_continue: bool,
}

impl CompiledCorsPolicy {
    /// Validates and compiles a [`CorsConfig`] into a [`CompiledCorsPolicy`].
    pub fn compile(config: &CorsConfig) -> Result<Self, CorsError> {
        config.validate()?;

        let origin = match &config.origin {
            OriginPolicy::Any => CompiledOrigin::Wildcard,
            OriginPolicy::Reflect => CompiledOrigin::Reflect,
            OriginPolicy::Disabled => CompiledOrigin::Disabled,
            OriginPolicy::Exact(s) if s == "*" => CompiledOrigin::Wildcard,
            OriginPolicy::Exact(s) => CompiledOrigin::Exact(s.clone()),
            OriginPolicy::List(items) => {
                if items.iter().any(|s| s == "*") {
                    CompiledOrigin::Wildcard
                } else {
                    CompiledOrigin::Set(items.iter().cloned().collect())
                }
            }
        };

        let methods_header = config
            .methods
            .iter()
            .map(|m| trim_ascii_ws(m).to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect::<Vec<_>>()
            .join(", ");

        let allowed_headers_header = config.allowed_headers.as_ref().map(|headers| {
            headers
                .iter()
                .map(|h| trim_ascii_ws(h))
                .filter(|h| !h.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        });

        let exposed_joined = config
            .exposed_headers
            .iter()
            .map(|h| trim_ascii_ws(h))
            .filter(|h| !h.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        let exposed_headers_header = if exposed_joined.is_empty() {
            None
        } else {
            Some(exposed_joined)
        };

        Ok(Self {
            origin,
            methods_header,
            allowed_headers_header,
            exposed_headers_header,
            credentials: config.credentials,
            max_age_header: config.max_age.map(|n| n.to_string()),
            options_success_status: config.options_success_status,
            preflight_continue: config.preflight_continue,
        })
    }

    /// Returns whether this policy uses static wildcard `"*"` origin.
    #[inline]
    pub fn is_wildcard(&self) -> bool {
        matches!(self.origin, CompiledOrigin::Wildcard)
    }

    /// Resolves the `Access-Control-Allow-Origin` value for `request_origin`, if permitted.
    pub fn resolve_allowed_origin(&self, request_origin: &str) -> Option<String> {
        if request_origin.is_empty() || !is_valid_header_value(request_origin) {
            return None;
        }
        match &self.origin {
            CompiledOrigin::Wildcard => Some("*".to_owned()),
            CompiledOrigin::Reflect => Some(request_origin.to_owned()),
            CompiledOrigin::Disabled => None,
            CompiledOrigin::Exact(expected) => {
                if expected == request_origin {
                    Some(request_origin.to_owned())
                } else {
                    None
                }
            }
            CompiledOrigin::Set(set) => {
                if set.contains(request_origin) {
                    Some(request_origin.to_owned())
                } else {
                    None
                }
            }
        }
    }

    /// Evaluates an incoming request and computes the CORS headers and `Vary` tokens to apply.
    pub fn evaluate(&self, req: &CorsRequestInfo<'_>) -> CorsDecision {
        if req.method.eq_ignore_ascii_case("OPTIONS")
            && req.origin.is_some()
            && req.request_method.is_some()
        {
            let mut vary = vec!["Origin", "Access-Control-Request-Method"];
            if self.allowed_headers_header.is_none() {
                vary.push("Access-Control-Request-Headers");
            }

            let mut headers = Vec::with_capacity(5);
            if let Some(allow_origin) = req
                .origin
                .and_then(|origin| self.resolve_allowed_origin(origin))
            {
                headers.push(("access-control-allow-origin", allow_origin));
                if self.credentials {
                    headers.push(("access-control-allow-credentials", "true".to_owned()));
                }
                if !self.methods_header.is_empty() {
                    headers.push(("access-control-allow-methods", self.methods_header.clone()));
                }
                if let Some(ref allowed) = self.allowed_headers_header {
                    if !allowed.is_empty() {
                        headers.push(("access-control-allow-headers", allowed.clone()));
                    }
                } else if let Some(req_headers) = req.request_headers
                    && !req_headers.is_empty()
                    && is_valid_header_value(req_headers)
                {
                    headers.push(("access-control-allow-headers", req_headers.to_owned()));
                }
                if let Some(ref max_age) = self.max_age_header {
                    headers.push(("access-control-max-age", max_age.clone()));
                }
            }

            return CorsDecision::Preflight {
                status: self.options_success_status,
                headers,
                vary,
                pass_through: self.preflight_continue,
            };
        }

        let mut vary = Vec::new();
        if !self.is_wildcard() {
            vary.push("Origin");
        }

        let mut headers = Vec::with_capacity(3);
        if let Some(allow_origin) = req
            .origin
            .and_then(|origin| self.resolve_allowed_origin(origin))
        {
            headers.push(("access-control-allow-origin", allow_origin));
            if self.credentials {
                headers.push(("access-control-allow-credentials", "true".to_owned()));
            }
            if let Some(ref exposed) = self.exposed_headers_header {
                headers.push(("access-control-expose-headers", exposed.clone()));
            }
        }

        CorsDecision::Actual { headers, vary }
    }
}
