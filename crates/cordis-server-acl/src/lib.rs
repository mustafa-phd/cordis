#![forbid(unsafe_code)]

//! Host header access control list (`server:acl`) middleware for `cordis-server`.
//!
//! Port of `packages/server/acl/src/index.ts`:
//! - Hooks `server/route-check` (`ServerRouteCheckEvent`) to enforce global and per-route `allowed_hosts` rules
//! - Always permits loopback hosts (`localhost`, `127.0.0.1`, `::1`, `[::1]`)
//! - Strips ports before matching (including bracketed IPv6 `[::1]:3000`)
//! - Supports exact host matching and `.domain` suffix matching (matching `domain` and `*.domain`)
//! - Binary `postcard` serialization for all config and route option types (`wasm32-unknown-unknown` compatible)

use cordis_core::{Context, CoreError, Disposable, EventOptions};
use cordis_server::{RouteOptionValue, RouteOptions, ServerRouteCheckEvent};
use serde::{Deserialize, Serialize};

/// Metadata key used inside [`RouteOptions::metadata`] for per-route ACL overrides.
pub const ROUTE_OPTION_ALLOWED_HOSTS: &str = "allowedHosts";

/// Host allowlist rule for [`AclConfig`] and per-route overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowedHosts {
    /// Allow any `Host` header (`true` in TypeScript).
    Any,
    /// Allow loopback hosts only (`false` in TypeScript).
    LoopbackOnly,
    /// Allow loopback hosts plus the listed hostnames or `.domain` suffixes.
    List(Vec<String>),
}

impl AllowedHosts {
    /// Creates an [`AllowedHosts::List`] from string entries.
    pub fn list<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::List(hosts.into_iter().map(Into::into).collect())
    }

    /// Converts this rule into a [`RouteOptionValue`] for storage in [`RouteOptions::metadata`].
    pub fn to_route_option_value(&self) -> RouteOptionValue {
        match self {
            Self::Any => RouteOptionValue::Bool(true),
            Self::LoopbackOnly => RouteOptionValue::Bool(false),
            Self::List(items) => RouteOptionValue::Array(
                items
                    .iter()
                    .map(|s| RouteOptionValue::String(s.clone()))
                    .collect(),
            ),
        }
    }

    /// Parses an [`AllowedHosts`] rule from a [`RouteOptionValue`].
    pub fn from_route_option_value(value: &RouteOptionValue) -> Option<Self> {
        match value {
            RouteOptionValue::Bool(true) => Some(Self::Any),
            RouteOptionValue::Bool(false) => Some(Self::LoopbackOnly),
            RouteOptionValue::Array(items) => {
                let mut hosts = Vec::with_capacity(items.len());
                for item in items {
                    if let RouteOptionValue::String(s) = item {
                        hosts.push(s.clone());
                    }
                }
                Some(Self::List(hosts))
            }
            _ => None,
        }
    }

    /// Serializes this rule to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes an [`AllowedHosts`] rule from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl From<bool> for AllowedHosts {
    fn from(allow_any: bool) -> Self {
        if allow_any {
            Self::Any
        } else {
            Self::LoopbackOnly
        }
    }
}

impl From<Vec<String>> for AllowedHosts {
    fn from(hosts: Vec<String>) -> Self {
        Self::List(hosts)
    }
}

/// Configuration for the `server:acl` component, serializable via `postcard`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclConfig {
    /// Default allowed `Host` header values across routes.
    /// `None` or `Some(AllowedHosts::Any)` allows any host.
    pub allowed_hosts: Option<AllowedHosts>,
}

impl AclConfig {
    /// Creates an [`AclConfig`] with no host restriction (`allowed_hosts: None`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an [`AclConfig`] with the given default [`AllowedHosts`] rule.
    pub fn with_allowed_hosts(allowed_hosts: impl Into<AllowedHosts>) -> Self {
        Self {
            allowed_hosts: Some(allowed_hosts.into()),
        }
    }

    /// Serializes this config to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes an [`AclConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Per-route ACL option wrapper, serializable via `postcard`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRouteOptions {
    /// Optional per-route `allowed_hosts` override.
    pub allowed_hosts: Option<AllowedHosts>,
}

impl AclRouteOptions {
    /// Attaches `allowed_hosts` to an existing [`RouteOptions`].
    pub fn apply_to(options: RouteOptions, allowed_hosts: impl Into<AllowedHosts>) -> RouteOptions {
        options.with_meta(
            ROUTE_OPTION_ALLOWED_HOSTS,
            allowed_hosts.into().to_route_option_value(),
        )
    }

    /// Extracts an [`AllowedHosts`] override from [`RouteOptions::metadata`], if present.
    pub fn extract(options: &RouteOptions) -> Option<AllowedHosts> {
        options
            .metadata
            .get(ROUTE_OPTION_ALLOWED_HOSTS)
            .and_then(AllowedHosts::from_route_option_value)
    }

    /// Serializes these route options to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes [`AclRouteOptions`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Returns `true` if `host` (already lowercased and port-stripped) is a loopback host.
#[inline]
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

/// Lowercases `host` and strips any trailing `:port`, preserving bracketed IPv6 literals.
pub fn strip_port(host: &str) -> String {
    let lower = host.to_ascii_lowercase();
    if lower.starts_with('[') {
        if let Some(end) = lower.find(']') {
            return lower[..=end].to_owned();
        }
        return lower;
    }
    if let Some(idx) = lower.find(':') {
        // Preserve bare IPv6 literal `::1` (multiple colons) while stripping `host:port`.
        if lower[idx + 1..].contains(':') {
            return lower;
        }
        return lower[..idx].to_owned();
    }
    lower
}

/// Returns `true` if `host` (already lowercased and port-stripped) matches `pattern`.
///
/// Patterns starting with `.` (e.g. `.example.com`) match both `example.com` and any subdomain
/// such as `api.example.com` or `a.b.example.com`.
pub fn match_host(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    if let Some(root) = pattern.strip_prefix('.') {
        host == root || host.ends_with(&pattern)
    } else {
        pattern == host
    }
}

/// Evaluates whether a request with `host_header` is permitted under `allowed`.
pub fn is_allowed(allowed: Option<&AllowedHosts>, host_header: Option<&str>) -> bool {
    let Some(rule) = allowed else {
        return true;
    };
    if matches!(rule, AllowedHosts::Any) {
        return true;
    }
    let host = strip_port(host_header.unwrap_or(""));
    if is_loopback_host(&host) {
        return true;
    }
    match rule {
        AllowedHosts::Any => true,
        AllowedHosts::LoopbackOnly => false,
        AllowedHosts::List(patterns) => patterns.iter().any(|p| match_host(p, &host)),
    }
}

/// Registers the `server:acl` route-check hook on `ctx`.
///
/// Whenever a route matches a request, this listener checks the route's `allowedHosts` metadata
/// (falling back to `config.allowed_hosts`) against the request's `Host` header, returning
/// `Some(true)` to veto disallowed requests.
pub fn register(ctx: &Context, config: AclConfig) -> Result<Disposable, CoreError> {
    let default_allowed = config.allowed_hosts;
    ctx.events().on::<ServerRouteCheckEvent, _>(
        move |payload| {
            let route_allowed = AclRouteOptions::extract(&payload.route.options);
            let effective = route_allowed.as_ref().or(default_allowed.as_ref());
            let host = payload.req.header("host");
            if !is_allowed(effective, host.as_deref()) {
                return Ok(Some(true));
            }
            Ok(None)
        },
        EventOptions::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_port_handles_ipv4_hostname_and_ipv6() {
        assert_eq!(strip_port("LOCALHOST:3000"), "localhost");
        assert_eq!(strip_port("api.example.com:8443"), "api.example.com");
        assert_eq!(strip_port("[::1]:8080"), "[::1]");
        assert_eq!(strip_port("[::1]"), "[::1]");
        assert_eq!(strip_port("::1"), "::1");
        assert_eq!(strip_port("127.0.0.1:80"), "127.0.0.1");
    }

    #[test]
    fn match_host_exact_and_suffix() {
        assert!(match_host("example.com", "example.com"));
        assert!(!match_host("example.com", "api.example.com"));
        assert!(match_host(".example.com", "example.com"));
        assert!(match_host(".example.com", "api.example.com"));
        assert!(match_host(".example.com", "a.b.example.com"));
        assert!(!match_host(".example.com", "example.org"));
        assert!(!match_host(".example.com", "notexample.com"));
    }

    #[test]
    fn postcard_roundtrip_all_types() {
        let configs = [
            AclConfig::new(),
            AclConfig::with_allowed_hosts(AllowedHosts::Any),
            AclConfig::with_allowed_hosts(AllowedHosts::LoopbackOnly),
            AclConfig::with_allowed_hosts(AllowedHosts::list([
                "public.example.com",
                ".example.org",
            ])),
        ];
        for cfg in configs {
            let bytes = cfg.to_postcard().unwrap();
            let decoded = AclConfig::from_postcard(&bytes).unwrap();
            assert_eq!(decoded, cfg);
        }

        let rule = AllowedHosts::list([".cordis.dev"]);
        assert_eq!(
            AllowedHosts::from_postcard(&rule.to_postcard().unwrap()).unwrap(),
            rule
        );

        let opts = AclRouteOptions {
            allowed_hosts: Some(AllowedHosts::LoopbackOnly),
        };
        assert_eq!(
            AclRouteOptions::from_postcard(&opts.to_postcard().unwrap()).unwrap(),
            opts
        );
    }
}
