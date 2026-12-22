//! Host header access control list (`server:acl`) middleware.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use cordis_core::lock::{read, write};
use cordis_core::{Context, CoreError, Disposable, EventOptions};
use serde::{Deserialize, Serialize};

use crate::{RouteOptionValue, RouteOptions, ServerRouteCheckEvent};

const MAX_ACL_CACHE_ENTRIES: usize = 4096;
pub const ROUTE_OPTION_ALLOWED_HOSTS: &str = "allowedHosts";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowedHosts {
    Any,
    LoopbackOnly,
    List(Vec<String>),
}

impl AllowedHosts {
    pub fn list<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::List(hosts.into_iter().map(Into::into).collect())
    }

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

    pub fn from_route_option_value(value: &RouteOptionValue) -> Option<Self> {
        match value {
            RouteOptionValue::Bool(true) => Some(Self::Any),
            RouteOptionValue::Bool(false) => Some(Self::LoopbackOnly),
            RouteOptionValue::Array(items) => Some(Self::List(
                items
                    .iter()
                    .filter_map(|item| match item {
                        RouteOptionValue::String(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
            )),
            _ => None,
        }
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclConfig {
    pub allowed_hosts: Option<AllowedHosts>,
}

impl AclConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_allowed_hosts(allowed_hosts: impl Into<AllowedHosts>) -> Self {
        Self {
            allowed_hosts: Some(allowed_hosts.into()),
        }
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRouteOptions {
    pub allowed_hosts: Option<AllowedHosts>,
}

impl AclRouteOptions {
    pub fn apply_to(options: RouteOptions, allowed_hosts: impl Into<AllowedHosts>) -> RouteOptions {
        options.with_meta(
            ROUTE_OPTION_ALLOWED_HOSTS,
            allowed_hosts.into().to_route_option_value(),
        )
    }

    pub fn extract(options: &RouteOptions) -> Option<AllowedHosts> {
        options
            .metadata
            .get(ROUTE_OPTION_ALLOWED_HOSTS)
            .and_then(AllowedHosts::from_route_option_value)
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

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

#[doc(hidden)]
pub fn parse_host_without_port_cow(host: &str) -> Option<Cow<'_, str>> {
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
        return is_valid_port(port).then(|| to_lower_cow(&host[..=end]));
    }
    if host.contains(['[', ']']) {
        return None;
    }
    if let Some((host_part, port)) = host.split_once(':') {
        if port.contains(':') {
            return Some(to_lower_cow(host));
        }
        return (!host_part.is_empty() && is_valid_port(port)).then(|| to_lower_cow(host_part));
    }
    Some(to_lower_cow(host))
}

pub fn parse_host_without_port(host: &str) -> Option<String> {
    parse_host_without_port_cow(host).map(Cow::into_owned)
}

pub fn strip_port(host: &str) -> String {
    parse_host_without_port(host).unwrap_or_default()
}

pub fn match_host(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    if let Some(root) = pattern.strip_prefix('.') {
        host == root || host.ends_with(&pattern)
    } else {
        pattern == host
    }
}

pub fn is_allowed(allowed: Option<&AllowedHosts>, host_header: Option<&str>) -> bool {
    let Some(rule) = allowed else { return true };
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledAllowedHosts {
    Any,
    LoopbackOnly,
    Index {
        exact: HashSet<String>,
        suffixes: HashSet<String>,
    },
}

impl CompiledAllowedHosts {
    pub fn compile(rule: &AllowedHosts) -> Self {
        match rule {
            AllowedHosts::Any => Self::Any,
            AllowedHosts::LoopbackOnly => Self::LoopbackOnly,
            AllowedHosts::List(patterns) => {
                Self::from_patterns(patterns.iter().map(String::as_str))
            }
        }
    }

    pub fn from_route_option_value(value: &RouteOptionValue) -> Option<Self> {
        match value {
            RouteOptionValue::Bool(true) => Some(Self::Any),
            RouteOptionValue::Bool(false) => Some(Self::LoopbackOnly),
            RouteOptionValue::Array(items) => Some(Self::from_patterns(items.iter().filter_map(
                |item| match item {
                    RouteOptionValue::String(s) => Some(s.as_str()),
                    _ => None,
                },
            ))),
            _ => None,
        }
    }

    fn from_patterns<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Self {
        let (mut exact, mut suffixes) = (HashSet::new(), HashSet::new());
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
                exact.contains(host)
                    || (!suffixes.is_empty()
                        && (suffixes.contains(host)
                            || host
                                .bytes()
                                .enumerate()
                                .any(|(i, b)| b == b'.' && suffixes.contains(&host[i + 1..]))))
            }
        }
    }
}

#[doc(hidden)]
pub struct AclPolicyCache {
    default: Arc<CompiledAllowedHosts>,
    custom: RwLock<HashMap<u64, Arc<CompiledAllowedHosts>>>,
}

impl AclPolicyCache {
    #[doc(hidden)]
    pub fn new(default: CompiledAllowedHosts) -> Self {
        Self {
            default: Arc::new(default),
            custom: RwLock::new(HashMap::new()),
        }
    }

    #[doc(hidden)]
    pub fn is_allowed(
        &self,
        route_id: u64,
        options: &RouteOptions,
        host_header: Option<&str>,
    ) -> bool {
        match options.metadata.get(ROUTE_OPTION_ALLOWED_HOSTS) {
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

    #[doc(hidden)]
    pub fn cached_len(&self) -> usize {
        read(&self.custom).len()
    }
}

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
            Ok((!allowed).then_some(true))
        },
        EventOptions::default(),
    )
}
