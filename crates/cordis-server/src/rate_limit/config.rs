//! Portable, `wasm32-unknown-unknown`-compatible rate-limit configuration, validation,
//! `postcard` binary serialization, and `RouteOptions` metadata helpers.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::forwarded::TrustProxyConfig;
use crate::{RouteOptionValue, RouteOptions};

/// Metadata key used inside [`RouteOptions::metadata`] for per-route rate-limit overrides.
pub const ROUTE_OPTION_RATE_LIMIT: &str = "rateLimit";

/// Default maximum requests per window.
pub const DEFAULT_MAX_REQUESTS: u64 = 100;

/// Default rate-limit window duration in milliseconds (60 seconds).
pub const DEFAULT_WINDOW_MS: u64 = 60_000;

/// Default maximum distinct keys tracked across all shards.
pub const DEFAULT_MAX_ENTRIES: usize = 65_536;

/// Default number of lock shards for the GCRA bucket store.
pub const DEFAULT_SHARDS: usize = 64;

/// Errors returned when validating or decoding rate-limit configurations.
#[derive(Debug)]
pub enum RateLimitError {
    /// `max_requests` must be greater than zero.
    InvalidMaxRequests,
    /// `window_ms` must be greater than zero.
    InvalidWindowMs,
    /// `max_entries` must be greater than zero.
    InvalidMaxEntries,
    /// `ban_threshold` was `Some(0)` or `ban_duration_ms` was `0` when ban is enabled.
    InvalidBanConfig,
    /// Trust-proxy configuration failed to compile.
    InvalidTrustProxy(String),
    /// Binary `postcard` serialization or deserialization error.
    Postcard(postcard::Error),
}

impl fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxRequests => {
                write!(f, "invalid rate-limit config: max_requests must be > 0")
            }
            Self::InvalidWindowMs => {
                write!(f, "invalid rate-limit config: window_ms must be > 0")
            }
            Self::InvalidMaxEntries => {
                write!(f, "invalid rate-limit config: max_entries must be > 0")
            }
            Self::InvalidBanConfig => write!(
                f,
                "invalid rate-limit config: ban_threshold and ban_duration_ms must be > 0"
            ),
            Self::InvalidTrustProxy(msg) => {
                write!(f, "invalid rate-limit trust_proxy config: {msg}")
            }
            Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
        }
    }
}

impl std::error::Error for RateLimitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Postcard(err) => Some(err),
            _ => None,
        }
    }
}

impl From<postcard::Error> for RateLimitError {
    fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
    }
}

/// Configuration for the `server:rate-limit` GCRA middleware, serializable via `postcard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Maximum number of requests permitted per `window_ms`.
    pub max_requests: u64,
    /// Rate-limit replenishment window in milliseconds.
    pub window_ms: u64,
    /// Optional burst capacity (defaults to `max_requests`).
    pub burst: Option<u64>,
    /// Maximum distinct client keys tracked across all shards before O(1) FIFO eviction.
    pub max_entries: usize,
    /// Number of sharded buckets (clamped to `1..=max_entries`).
    pub shards: usize,
    /// Exempt keys, IP addresses, CIDR ranges, or named subnets (`loopback`, `linklocal`, `uniquelocal`).
    pub allowlist: Vec<String>,
    /// Trusted reverse-proxy policy used with `forwarded::evaluate` when keying by client IP.
    pub trust_proxy: TrustProxyConfig,
    /// Optional consecutive rate-limit violations before temporarily banning a key.
    pub ban_threshold: Option<u32>,
    /// Duration of a temporary ban in milliseconds (used when `ban_threshold` is `Some`).
    pub ban_duration_ms: u64,
    /// Whether to emit `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` headers.
    pub add_headers: bool,
    /// Optional custom message returned in HTTP `429 Too Many Requests` responses.
    pub error_message: Option<String>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: DEFAULT_MAX_REQUESTS,
            window_ms: DEFAULT_WINDOW_MS,
            burst: None,
            max_entries: DEFAULT_MAX_ENTRIES,
            shards: DEFAULT_SHARDS,
            allowlist: Vec::new(),
            trust_proxy: TrustProxyConfig::None,
            ban_threshold: None,
            ban_duration_ms: DEFAULT_WINDOW_MS,
            add_headers: true,
            error_message: None,
        }
    }
}

impl RateLimitConfig {
    /// Creates a [`RateLimitConfig`] allowing `max_requests` per `window_ms` milliseconds.
    pub fn new(max_requests: u64, window_ms: u64) -> Self {
        Self {
            max_requests,
            window_ms,
            ban_duration_ms: window_ms,
            ..Self::default()
        }
    }

    /// Sets the burst capacity.
    pub fn with_burst(mut self, burst: u64) -> Self {
        self.burst = Some(burst);
        self
    }

    /// Sets the maximum number of tracked keys across all shards.
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Sets the number of lock shards.
    pub fn with_shards(mut self, shards: usize) -> Self {
        self.shards = shards;
        self
    }

    /// Sets the allowlist of exact keys, IP addresses, CIDR ranges, or named subnets.
    pub fn with_allowlist<I, S>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowlist = entries.into_iter().map(Into::into).collect();
        self
    }

    /// Configures trusted proxy hops/CIDRs for client IP resolution via `forwarded::evaluate`.
    pub fn with_trust_proxy(mut self, trust_proxy: TrustProxyConfig) -> Self {
        self.trust_proxy = trust_proxy;
        self
    }

    /// Enables temporary banning after `threshold` consecutive violations for `duration_ms` ms.
    pub fn with_ban(mut self, threshold: u32, duration_ms: u64) -> Self {
        self.ban_threshold = Some(threshold);
        self.ban_duration_ms = duration_ms;
        self
    }

    /// Controls whether `X-RateLimit-*` headers are emitted on responses.
    pub fn with_headers(mut self, add_headers: bool) -> Self {
        self.add_headers = add_headers;
        self
    }

    /// Sets a custom HTTP `429` error message.
    pub fn with_error_message(mut self, message: impl Into<String>) -> Self {
        self.error_message = Some(message.into());
        self
    }

    /// Validates all configuration parameters.
    pub fn validate(&self) -> Result<(), RateLimitError> {
        if self.max_requests == 0 {
            return Err(RateLimitError::InvalidMaxRequests);
        }
        if self.window_ms == 0 {
            return Err(RateLimitError::InvalidWindowMs);
        }
        if self.max_entries == 0 {
            return Err(RateLimitError::InvalidMaxEntries);
        }
        if let Some(0) = self.burst {
            return Err(RateLimitError::InvalidMaxRequests);
        }
        if let Some(threshold) = self.ban_threshold
            && (threshold == 0 || self.ban_duration_ms == 0)
        {
            return Err(RateLimitError::InvalidBanConfig);
        }
        Ok(())
    }

    /// Serializes this configuration to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`RateLimitConfig`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Per-route rate-limit override stored in [`RouteOptions::metadata`] under [`ROUTE_OPTION_RATE_LIMIT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RateLimitRouteOverride {
    /// Disable rate limiting on this route (`rateLimit: false`).
    Disabled,
    /// Inherit the global rate-limit policy (`rateLimit: true`).
    Inherit,
    /// Apply a custom per-route [`RateLimitConfig`].
    Custom(RateLimitConfig),
}

impl RateLimitRouteOverride {
    /// Attaches this override to [`RouteOptions::metadata`].
    pub fn apply_to(options: RouteOptions, rule: Self) -> RouteOptions {
        options.with_meta(ROUTE_OPTION_RATE_LIMIT, rule.to_route_option_value())
    }

    /// Extracts a [`RateLimitRouteOverride`] from [`RouteOptions::metadata`], if present.
    pub fn extract(options: &RouteOptions) -> Option<Self> {
        options
            .metadata
            .get(ROUTE_OPTION_RATE_LIMIT)
            .and_then(Self::from_route_option_value)
    }

    /// Converts this override into a [`RouteOptionValue`].
    pub fn to_route_option_value(&self) -> RouteOptionValue {
        match self {
            Self::Disabled => RouteOptionValue::Bool(false),
            Self::Inherit => RouteOptionValue::Bool(true),
            Self::Custom(cfg) => {
                let mut map = BTreeMap::new();
                map.insert(
                    "maxRequests".to_owned(),
                    RouteOptionValue::Int(cfg.max_requests as i64),
                );
                map.insert(
                    "windowMs".to_owned(),
                    RouteOptionValue::Int(cfg.window_ms as i64),
                );
                if let Some(burst) = cfg.burst {
                    map.insert("burst".to_owned(), RouteOptionValue::Int(burst as i64));
                }
                map.insert(
                    "maxEntries".to_owned(),
                    RouteOptionValue::Int(cfg.max_entries as i64),
                );
                map.insert(
                    "shards".to_owned(),
                    RouteOptionValue::Int(cfg.shards as i64),
                );
                if !cfg.allowlist.is_empty() {
                    map.insert(
                        "allowlist".to_owned(),
                        RouteOptionValue::Array(
                            cfg.allowlist
                                .iter()
                                .map(|s| RouteOptionValue::String(s.clone()))
                                .collect(),
                        ),
                    );
                }
                map.insert(
                    "trustProxy".to_owned(),
                    trust_proxy_to_option_value(&cfg.trust_proxy),
                );
                if let Some(threshold) = cfg.ban_threshold {
                    map.insert(
                        "banThreshold".to_owned(),
                        RouteOptionValue::Int(i64::from(threshold)),
                    );
                    map.insert(
                        "banDurationMs".to_owned(),
                        RouteOptionValue::Int(cfg.ban_duration_ms as i64),
                    );
                }
                map.insert(
                    "addHeaders".to_owned(),
                    RouteOptionValue::Bool(cfg.add_headers),
                );
                if let Some(ref msg) = cfg.error_message {
                    map.insert(
                        "errorMessage".to_owned(),
                        RouteOptionValue::String(msg.clone()),
                    );
                }
                RouteOptionValue::Map(map)
            }
        }
    }

    /// Parses a [`RateLimitRouteOverride`] from a [`RouteOptionValue`].
    pub fn from_route_option_value(value: &RouteOptionValue) -> Option<Self> {
        match value {
            RouteOptionValue::Bool(false) => Some(Self::Disabled),
            RouteOptionValue::Bool(true) => Some(Self::Inherit),
            RouteOptionValue::Map(map) => {
                let mut cfg = RateLimitConfig::default();
                if let Some(RouteOptionValue::Int(v)) = map.get("maxRequests")
                    && *v > 0
                {
                    cfg.max_requests = *v as u64;
                }
                if let Some(RouteOptionValue::Int(v)) = map.get("windowMs")
                    && *v > 0
                {
                    cfg.window_ms = *v as u64;
                    cfg.ban_duration_ms = cfg.window_ms;
                }
                if let Some(RouteOptionValue::Int(v)) = map.get("burst")
                    && *v > 0
                {
                    cfg.burst = Some(*v as u64);
                }
                if let Some(RouteOptionValue::Int(v)) = map.get("maxEntries")
                    && *v > 0
                {
                    cfg.max_entries = *v as usize;
                }
                if let Some(RouteOptionValue::Int(v)) = map.get("shards")
                    && *v > 0
                {
                    cfg.shards = *v as usize;
                }
                if let Some(RouteOptionValue::Array(items)) = map.get("allowlist") {
                    cfg.allowlist = items
                        .iter()
                        .filter_map(|v| match v {
                            RouteOptionValue::String(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect();
                }
                if let Some(tp) = map.get("trustProxy") {
                    cfg.trust_proxy = trust_proxy_from_option_value(tp);
                }
                if let Some(RouteOptionValue::Int(v)) = map.get("banThreshold")
                    && *v > 0
                {
                    cfg.ban_threshold = Some(*v as u32);
                }
                if let Some(RouteOptionValue::Int(v)) = map.get("banDurationMs")
                    && *v > 0
                {
                    cfg.ban_duration_ms = *v as u64;
                }
                if let Some(RouteOptionValue::Bool(v)) = map.get("addHeaders") {
                    cfg.add_headers = *v;
                }
                if let Some(RouteOptionValue::String(s)) = map.get("errorMessage") {
                    cfg.error_message = Some(s.clone());
                }
                Some(Self::Custom(cfg))
            }
            _ => None,
        }
    }

    /// Serializes this override to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes a [`RateLimitRouteOverride`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

fn trust_proxy_to_option_value(tp: &TrustProxyConfig) -> RouteOptionValue {
    match tp {
        TrustProxyConfig::None => RouteOptionValue::Bool(false),
        TrustProxyConfig::All => RouteOptionValue::Bool(true),
        TrustProxyConfig::Hops(n) => RouteOptionValue::Int(*n as i64),
        TrustProxyConfig::Ranges(ranges) => RouteOptionValue::Array(
            ranges
                .iter()
                .map(|s| RouteOptionValue::String(s.clone()))
                .collect(),
        ),
    }
}

fn trust_proxy_from_option_value(val: &RouteOptionValue) -> TrustProxyConfig {
    match val {
        RouteOptionValue::Bool(false) => TrustProxyConfig::None,
        RouteOptionValue::Bool(true) => TrustProxyConfig::All,
        RouteOptionValue::Int(n) if *n > 0 => TrustProxyConfig::Hops(*n as usize),
        RouteOptionValue::Array(items) => TrustProxyConfig::Ranges(
            items
                .iter()
                .filter_map(|v| match v {
                    RouteOptionValue::String(s) => Some(s.clone()),
                    _ => None,
                })
                .collect(),
        ),
        _ => TrustProxyConfig::None,
    }
}
