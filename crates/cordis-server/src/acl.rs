//! Host header access control list (`server:acl`) middleware for `cordis-server`.
//!
//! Port of `packages/server/acl/src/index.ts`:
//! - Hooks `server/route-check` (`ServerRouteCheckEvent`) to enforce global and per-route `allowed_hosts` rules
//! - Always permits loopback hosts (`localhost`, `127.0.0.1`, `::1`, `[::1]`)
//! - Strips ports before matching (including bracketed IPv6 `[::1]:3000`)
//! - Supports exact host matching and `.domain` suffix matching (matching `domain` and `*.domain`)
//! - Binary `postcard` serialization for all config and route option types (`wasm32-unknown-unknown` compatible)

use cordis_core::lock::{read, write};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use crate::{RouteOptionValue, RouteOptions, ServerRouteCheckEvent};
use cordis_core::{Context, CoreError, Disposable, EventOptions};
use serde::{Deserialize, Serialize};

/// Upper bound on cached per-route compiled ACL policies to prevent unbounded growth
/// across dynamic route registration/disposal cycles.
const MAX_ACL_CACHE_ENTRIES: usize = 4096;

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
        cordis_core::encode_postcard(self)
    }

    /// Deserializes an [`AllowedHosts`] rule from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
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
        cordis_core::encode_postcard(self)
    }

    /// Deserializes an [`AclConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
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
        cordis_core::encode_postcard(self)
    }

    /// Deserializes [`AclRouteOptions`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Returns `true` if `host` (already lowercased and port-stripped) is a loopback host.
#[inline]
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

#[inline]
fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

#[inline]
fn to_lower_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

/// Strictly parses and lowercases a `Host` header value without allocating when already lowercase,
/// stripping any valid `:port`.
pub(crate) fn parse_host_without_port_cow(host: &str) -> Option<Cow<'_, str>> {
    if host.is_empty() {
        return None;
    }
    if host.starts_with('[') {
        let end = host.find(']')?;
        if end == 1 {
            return None;
        }
        let suffix = &host[end + 1..];
        if suffix.is_empty() {
            return Some(to_lower_cow(host));
        }
        let port = suffix.strip_prefix(':')?;
        if !is_valid_port(port) {
            return None;
        }
        return Some(to_lower_cow(&host[..=end]));
    }
    if host.contains('[') || host.contains(']') {
        return None;
    }
    if let Some(idx) = host.find(':') {
        // Preserve bare IPv6 literal `::1` (multiple colons) while strictly validating `host:port`.
        if host[idx + 1..].contains(':') {
            return Some(to_lower_cow(host));
        }
        let host_part = &host[..idx];
        let port = &host[idx + 1..];
        if host_part.is_empty() || !is_valid_port(port) {
            return None;
        }
        return Some(to_lower_cow(host_part));
    }
    Some(to_lower_cow(host))
}

/// Strictly parses and lowercases a `Host` header value, stripping any valid `:port`.
///
/// Returns `None` if `host` is empty or syntactically malformed (for example unclosed `[`,
/// trailing junk after `]`, empty/non-numeric/out-of-range ports, or leading `+` on the port).
pub fn parse_host_without_port(host: &str) -> Option<String> {
    parse_host_without_port_cow(host).map(Cow::into_owned)
}

/// Lowercases `host` and strips any valid trailing `:port`, preserving bracketed IPv6 literals.
///
/// Returns an empty string if `host` is malformed.
pub fn strip_port(host: &str) -> String {
    parse_host_without_port(host).unwrap_or_default()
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
    let Some(host) = host_header.and_then(parse_host_without_port_cow) else {
        return false;
    };
    if is_loopback_host(&host) {
        return true;
    }
    match rule {
        AllowedHosts::Any => true,
        AllowedHosts::LoopbackOnly => false,
        AllowedHosts::List(patterns) => patterns.iter().any(|p| match_host(p, &host)),
    }
}

/// Pre-compiled host allowlist providing O(1) exact lookups and bounded-label-depth
/// `.domain` suffix matching with zero per-request pattern cloning or lowercasing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledAllowedHosts {
    /// Allow any `Host` header.
    Any,
    /// Allow loopback hosts only.
    LoopbackOnly,
    /// Allow loopback hosts plus exact lowercased hosts and normalized `.domain` suffixes.
    Index {
        /// Exact lowercased hostnames (patterns not starting with `.`).
        exact: HashSet<String>,
        /// Normalized lowercased root domains without the leading `.` (from `.domain` patterns).
        suffixes: HashSet<String>,
    },
}

impl CompiledAllowedHosts {
    /// Compiles an [`AllowedHosts`] rule into an indexed matcher.
    pub fn compile(rule: &AllowedHosts) -> Self {
        match rule {
            AllowedHosts::Any => Self::Any,
            AllowedHosts::LoopbackOnly => Self::LoopbackOnly,
            AllowedHosts::List(patterns) => {
                Self::from_patterns(patterns.iter().map(String::as_str))
            }
        }
    }

    /// Compiles a [`RouteOptionValue`] directly without allocating an intermediate `Vec<String>`.
    pub fn from_route_option_value(value: &RouteOptionValue) -> Option<Self> {
        match value {
            RouteOptionValue::Bool(true) => Some(Self::Any),
            RouteOptionValue::Bool(false) => Some(Self::LoopbackOnly),
            RouteOptionValue::Array(items) => {
                let patterns = items.iter().filter_map(|item| match item {
                    RouteOptionValue::String(s) => Some(s.as_str()),
                    _ => None,
                });
                Some(Self::from_patterns(patterns))
            }
            _ => None,
        }
    }

    fn from_patterns<'a, I>(patterns: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut exact = HashSet::new();
        let mut suffixes = HashSet::new();
        for pattern in patterns {
            let lower = pattern.to_ascii_lowercase();
            if let Some(root) = lower.strip_prefix('.') {
                suffixes.insert(root.to_owned());
            } else {
                exact.insert(lower);
            }
        }
        Self::Index { exact, suffixes }
    }

    /// Evaluates whether a request with `host_header` is permitted under this compiled rule.
    pub fn is_allowed(&self, host_header: Option<&str>) -> bool {
        if matches!(self, Self::Any) {
            return true;
        }
        let Some(host) = host_header.and_then(parse_host_without_port_cow) else {
            return false;
        };
        let host = host.as_ref();
        if is_loopback_host(host) {
            return true;
        }
        match self {
            Self::Any => true,
            Self::LoopbackOnly => false,
            Self::Index { exact, suffixes } => {
                if exact.contains(host) {
                    return true;
                }
                if !suffixes.is_empty() {
                    if suffixes.contains(host) {
                        return true;
                    }
                    for (idx, b) in host.bytes().enumerate() {
                        if b == b'.' && suffixes.contains(&host[idx + 1..]) {
                            return true;
                        }
                    }
                }
                false
            }
        }
    }
}

struct AclPolicyCache {
    default: Arc<CompiledAllowedHosts>,
    custom: RwLock<HashMap<u64, Arc<CompiledAllowedHosts>>>,
}

impl AclPolicyCache {
    fn new(default: CompiledAllowedHosts) -> Self {
        Self {
            default: Arc::new(default),
            custom: RwLock::new(HashMap::new()),
        }
    }

    fn is_allowed(&self, route_id: u64, options: &RouteOptions, host_header: Option<&str>) -> bool {
        // Lock-free fast path for routes without array overrides.
        match options.metadata.get(ROUTE_OPTION_ALLOWED_HOSTS) {
            None => self.default.is_allowed(host_header),
            Some(RouteOptionValue::Bool(true)) => true,
            Some(RouteOptionValue::Bool(false)) => {
                CompiledAllowedHosts::LoopbackOnly.is_allowed(host_header)
            }
            Some(value @ RouteOptionValue::Array(_)) => {
                if let Some(cached) = read(&self.custom).get(&route_id) {
                    return cached.is_allowed(host_header);
                }
                let compiled = Arc::new(
                    CompiledAllowedHosts::from_route_option_value(value)
                        .unwrap_or(CompiledAllowedHosts::Any),
                );
                let allowed = compiled.is_allowed(host_header);
                let mut guard = write(&self.custom);
                if guard.len() >= MAX_ACL_CACHE_ENTRIES {
                    guard.clear();
                }
                guard.entry(route_id).or_insert(compiled);
                allowed
            }
            _ => self.default.is_allowed(host_header),
        }
    }

    #[cfg(test)]
    fn cached_len(&self) -> usize {
        read(&self.custom).len()
    }
}

/// Registers the `server:acl` route-check hook on `ctx`.
///
/// Whenever a route matches a request, this listener checks the route's `allowedHosts` metadata
/// (falling back to `config.allowed_hosts`) against the request's `Host` header, returning
/// `Some(true)` to veto disallowed requests.
pub fn register(ctx: &Context, config: AclConfig) -> Result<Disposable, CoreError> {
    let default_compiled = config
        .allowed_hosts
        .as_ref()
        .map(CompiledAllowedHosts::compile)
        .unwrap_or(CompiledAllowedHosts::Any);
    let cache = Arc::new(AclPolicyCache::new(default_compiled));
    ctx.events().on::<ServerRouteCheckEvent, _>(
        move |payload| {
            let allowed = payload.req.with_headers(|h| {
                cache.is_allowed(
                    payload.route.id,
                    &payload.route.options,
                    h.get_cow("host").as_deref(),
                )
            });
            if !allowed {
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
    fn strict_host_port_validation_rejects_malformed_hosts() {
        let valid = [
            ("[::1]", "[::1]"),
            ("[::1]:8080", "[::1]"),
            ("::1", "::1"),
            ("localhost:3000", "localhost"),
            ("127.0.0.1:80", "127.0.0.1"),
            ("Example.COM:443", "example.com"),
        ];
        for (input, expected) in valid {
            assert_eq!(
                parse_host_without_port(input).as_deref(),
                Some(expected),
                "expected valid host for {input:?}"
            );
            assert!(
                is_allowed(Some(&AllowedHosts::LoopbackOnly), Some(input))
                    == is_loopback_host(expected)
            );
        }

        let malformed = [
            "",
            "[::1]evil.com",
            "[::1]:notaport",
            "[::1]:99999",
            "[::1]:70000",
            "[::1]:+80",
            "[::1]:",
            "[::1]@attacker.example",
            "[::1",
            "[]",
            "localhost:notaport",
            "localhost:",
            "localhost:70000",
            "localhost:+3000",
            ":8080",
            "foo[bar]",
        ];
        for bad in malformed {
            assert_eq!(
                parse_host_without_port(bad),
                None,
                "expected None for malformed host {bad:?}"
            );
            assert!(
                !is_allowed(Some(&AllowedHosts::LoopbackOnly), Some(bad)),
                "LoopbackOnly must reject malformed host {bad:?}"
            );
            assert!(
                !is_allowed(
                    Some(&AllowedHosts::list(["example.com", ".evil.com"])),
                    Some(bad)
                ),
                "List rule must reject malformed host {bad:?}"
            );
        }

        assert!(!is_allowed(Some(&AllowedHosts::LoopbackOnly), None));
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

    #[test]
    fn compiled_allowed_hosts_matches_exact_suffix_and_loopback() {
        let rule = AllowedHosts::list(["API.Example.COM", ".Cordis.Dev", "[2001:db8::1]"]);
        let compiled = CompiledAllowedHosts::compile(&rule);

        for host in [
            "api.example.com",
            "API.EXAMPLE.COM:8443",
            "cordis.dev",
            "docs.cordis.dev",
            "a.b.c.cordis.dev:443",
            "[2001:db8::1]:8080",
            "localhost:3000",
            "127.0.0.1",
            "[::1]:9000",
        ] {
            assert!(
                compiled.is_allowed(Some(host)),
                "expected {host:?} to be allowed"
            );
            assert_eq!(
                compiled.is_allowed(Some(host)),
                is_allowed(Some(&rule), Some(host))
            );
        }

        for host in [
            "example.com",
            "sub.api.example.com",
            "notcordis.dev",
            "cordis.dev.evil.com",
            "evil.com",
            "",
            "[::1]evil.com",
        ] {
            assert!(
                !compiled.is_allowed(Some(host)),
                "expected {host:?} to be denied"
            );
            assert_eq!(
                compiled.is_allowed(Some(host)),
                is_allowed(Some(&rule), Some(host))
            );
        }
        assert!(!compiled.is_allowed(None));
    }

    #[test]
    fn acl_policy_cache_reuses_compiled_route_entries() {
        let cache = AclPolicyCache::new(CompiledAllowedHosts::LoopbackOnly);
        let route_opts = AclRouteOptions::apply_to(
            RouteOptions::new(),
            AllowedHosts::list(["tenant.example.com", ".allowed.org"]),
        );

        assert_eq!(cache.cached_len(), 0);
        assert!(cache.is_allowed(42, &route_opts, Some("tenant.example.com:443")));
        assert_eq!(cache.cached_len(), 1);
        assert!(cache.is_allowed(42, &route_opts, Some("sub.allowed.org")));
        assert!(!cache.is_allowed(42, &route_opts, Some("denied.org")));
        assert_eq!(cache.cached_len(), 1);

        // Lock-free fast paths do not populate the custom cache.
        let any_opts = AclRouteOptions::apply_to(RouteOptions::new(), AllowedHosts::Any);
        let loopback_opts =
            AclRouteOptions::apply_to(RouteOptions::new(), AllowedHosts::LoopbackOnly);
        assert!(cache.is_allowed(43, &any_opts, Some("anything.example")));
        assert!(!cache.is_allowed(44, &loopback_opts, Some("anything.example")));
        assert!(cache.is_allowed(45, &RouteOptions::new(), Some("localhost")));
        assert_eq!(cache.cached_len(), 1);
    }

    #[test]
    fn parse_host_without_port_cow_borrows_lowercase_inputs() {
        for (input, expected) in [
            ("api.example.com", "api.example.com"),
            ("api.example.com:8443", "api.example.com"),
            ("localhost:3000", "localhost"),
            ("[::1]:8080", "[::1]"),
            ("::1", "::1"),
        ] {
            let parsed = parse_host_without_port_cow(input).expect("valid host");
            assert!(
                matches!(parsed, Cow::Borrowed(_)),
                "expected Cow::Borrowed for already-lowercase host {input:?}"
            );
            assert_eq!(parsed.as_ref(), expected);
        }

        for (input, expected) in [
            ("API.Example.COM", "api.example.com"),
            ("LOCALHOST:3000", "localhost"),
            ("[2001:DB8::1]:443", "[2001:db8::1]"),
        ] {
            let parsed = parse_host_without_port_cow(input).expect("valid host");
            assert!(
                matches!(parsed, Cow::Owned(_)),
                "expected Cow::Owned for uppercase host {input:?}"
            );
            assert_eq!(parsed.as_ref(), expected);
        }
    }
}
