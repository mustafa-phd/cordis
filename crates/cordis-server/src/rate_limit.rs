//! O(1) Generic Cell Rate Algorithm (GCRA) HTTP rate-limiting middleware (`server:rate-limit`).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::BuildHasher;
use std::sync::Mutex;

use cordis_core::lock::lock;
use serde::{Deserialize, Serialize};

use crate::forwarded::{
    Cidr, CidrTrie, CompiledTrustProxy, TrustProxyConfig, evaluate as evaluate_forwarded,
    expand_named_subnet, parse_ip,
};
use crate::{RouteOptionValue, RouteOptions};

pub const ROUTE_OPTION_RATE_LIMIT: &str = "rateLimit";
pub const DEFAULT_MAX_REQUESTS: u64 = 100;
pub const DEFAULT_WINDOW_MS: u64 = 60_000;
pub const DEFAULT_MAX_ENTRIES: usize = 65_536;
pub const DEFAULT_SHARDS: usize = 64;

#[derive(Debug)]
pub enum RateLimitError {
    InvalidMaxRequests,
    InvalidWindowMs,
    InvalidMaxEntries,
    InvalidBanConfig,
    InvalidTrustProxy(String),
    Postcard(postcard::Error),
}

impl fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxRequests => {
                write!(f, "invalid rate-limit config: max_requests must be > 0")
            }
            Self::InvalidWindowMs => write!(f, "invalid rate-limit config: window_ms must be > 0"),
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
            Self::Postcard(e) => write!(f, "postcard codec error: {e}"),
        }
    }
}

impl std::error::Error for RateLimitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Postcard(e) => Some(e),
            _ => None,
        }
    }
}

impl From<postcard::Error> for RateLimitError {
    fn from(e: postcard::Error) -> Self {
        Self::Postcard(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub max_requests: u64,
    pub window_ms: u64,
    pub burst: Option<u64>,
    pub max_entries: usize,
    pub shards: usize,
    pub allowlist: Vec<String>,
    pub trust_proxy: TrustProxyConfig,
    pub ban_threshold: Option<u32>,
    pub ban_duration_ms: u64,
    pub add_headers: bool,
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
    pub fn new(max_requests: u64, window_ms: u64) -> Self {
        Self {
            max_requests,
            window_ms,
            ban_duration_ms: window_ms,
            ..Self::default()
        }
    }
    pub fn with_burst(mut self, burst: u64) -> Self {
        self.burst = Some(burst);
        self
    }
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }
    pub fn with_shards(mut self, shards: usize) -> Self {
        self.shards = shards;
        self
    }
    pub fn with_allowlist<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        entries: I,
    ) -> Self {
        self.allowlist = entries.into_iter().map(Into::into).collect();
        self
    }
    pub fn with_trust_proxy(mut self, trust_proxy: TrustProxyConfig) -> Self {
        self.trust_proxy = trust_proxy;
        self
    }
    pub fn with_ban(mut self, threshold: u32, duration_ms: u64) -> Self {
        self.ban_threshold = Some(threshold);
        self.ban_duration_ms = duration_ms;
        self
    }
    pub fn with_headers(mut self, add_headers: bool) -> Self {
        self.add_headers = add_headers;
        self
    }
    pub fn with_error_message(mut self, message: impl Into<String>) -> Self {
        self.error_message = Some(message.into());
        self
    }

    pub fn validate(&self) -> Result<(), RateLimitError> {
        if self.max_requests == 0 || self.burst == Some(0) {
            return Err(RateLimitError::InvalidMaxRequests);
        }
        if self.window_ms == 0 {
            return Err(RateLimitError::InvalidWindowMs);
        }
        if self.max_entries == 0 {
            return Err(RateLimitError::InvalidMaxEntries);
        }
        if let Some(t) = self.ban_threshold
            && (t == 0 || self.ban_duration_ms == 0)
        {
            return Err(RateLimitError::InvalidBanConfig);
        }
        Ok(())
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RateLimitRouteOverride {
    Disabled,
    Inherit,
    Custom(RateLimitConfig),
}

fn str_vec(items: &[RouteOptionValue]) -> Vec<String> {
    items
        .iter()
        .filter_map(|v| match v {
            RouteOptionValue::String(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

impl RateLimitRouteOverride {
    pub fn apply_to(options: RouteOptions, rule: Self) -> RouteOptions {
        options.with_meta(ROUTE_OPTION_RATE_LIMIT, rule.to_route_option_value())
    }

    pub fn extract(options: &RouteOptions) -> Option<Self> {
        options
            .metadata
            .get(ROUTE_OPTION_RATE_LIMIT)
            .and_then(Self::from_route_option_value)
    }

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
                if let Some(b) = cfg.burst {
                    map.insert("burst".to_owned(), RouteOptionValue::Int(b as i64));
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
                                .cloned()
                                .map(RouteOptionValue::String)
                                .collect(),
                        ),
                    );
                }
                let tp_val = match &cfg.trust_proxy {
                    TrustProxyConfig::None => RouteOptionValue::Bool(false),
                    TrustProxyConfig::All => RouteOptionValue::Bool(true),
                    TrustProxyConfig::Hops(n) => RouteOptionValue::Int(*n as i64),
                    TrustProxyConfig::Ranges(r) => RouteOptionValue::Array(
                        r.iter().cloned().map(RouteOptionValue::String).collect(),
                    ),
                };
                map.insert("trustProxy".to_owned(), tp_val);
                if let Some(t) = cfg.ban_threshold {
                    map.insert(
                        "banThreshold".to_owned(),
                        RouteOptionValue::Int(i64::from(t)),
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

    pub fn from_route_option_value(value: &RouteOptionValue) -> Option<Self> {
        match value {
            RouteOptionValue::Bool(false) => Some(Self::Disabled),
            RouteOptionValue::Bool(true) => Some(Self::Inherit),
            RouteOptionValue::Map(map) => {
                let mut cfg = RateLimitConfig::default();
                let pos_int = |k: &str| match map.get(k) {
                    Some(RouteOptionValue::Int(v)) if *v > 0 => Some(*v as u64),
                    _ => None,
                };
                if let Some(v) = pos_int("maxRequests") {
                    cfg.max_requests = v;
                }
                if let Some(v) = pos_int("windowMs") {
                    cfg.window_ms = v;
                    cfg.ban_duration_ms = v;
                }
                if let Some(v) = pos_int("burst") {
                    cfg.burst = Some(v);
                }
                if let Some(v) = pos_int("maxEntries") {
                    cfg.max_entries = v as usize;
                }
                if let Some(v) = pos_int("shards") {
                    cfg.shards = v as usize;
                }
                if let Some(RouteOptionValue::Array(items)) = map.get("allowlist") {
                    cfg.allowlist = str_vec(items);
                }
                if let Some(tp) = map.get("trustProxy") {
                    cfg.trust_proxy = match tp {
                        RouteOptionValue::Bool(true) => TrustProxyConfig::All,
                        RouteOptionValue::Int(n) if *n > 0 => TrustProxyConfig::Hops(*n as usize),
                        RouteOptionValue::Array(items) => TrustProxyConfig::Ranges(str_vec(items)),
                        _ => TrustProxyConfig::None,
                    };
                }
                if let Some(v) = pos_int("banThreshold") {
                    cfg.ban_threshold = Some(v as u32);
                }
                if let Some(v) = pos_int("banDurationMs") {
                    cfg.ban_duration_ms = v;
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

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcraParams {
    pub limit: u64,
    pub emission_interval_ns: u64,
    pub burst_tolerance_ns: u64,
}

impl GcraParams {
    pub fn from_config(max_requests: u64, window_ms: u64, burst: Option<u64>) -> Self {
        let emission_interval_ns =
            (window_ms.saturating_mul(1_000_000) / max_requests.max(1)).max(1);
        let limit = burst.unwrap_or(max_requests).max(1);
        Self {
            limit,
            emission_interval_ns,
            burst_tolerance_ns: emission_interval_ns.saturating_mul(limit),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompiledAllowlist {
    exact_keys: HashSet<String>,
    cidr_trie: CidrTrie,
}

impl CompiledAllowlist {
    pub fn compile(entries: &[String]) -> Self {
        let (mut exact_keys, mut cidr_trie) = (HashSet::new(), CidrTrie::new());
        for trimmed in entries.iter().map(|e| e.trim()).filter(|s| !s.is_empty()) {
            if let Some(preset) = expand_named_subnet(trimmed) {
                preset.iter().copied().for_each(|c| cidr_trie.insert(c));
            } else {
                if let Ok(cidr) = Cidr::parse(trimmed) {
                    cidr_trie.insert(cidr);
                }
                exact_keys.insert(trimmed.to_owned());
            }
        }
        Self {
            exact_keys,
            cidr_trie,
        }
    }

    #[inline]
    pub fn is_allowed(&self, key: &str) -> bool {
        self.exact_keys.contains(key)
            || (!self.cidr_trie.is_empty()
                && parse_ip(key).is_some_and(|ip| self.cidr_trie.contains(ip)))
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRateLimitPolicy {
    pub params: GcraParams,
    pub allowlist: CompiledAllowlist,
    pub trust_proxy: CompiledTrustProxy,
    pub ban_threshold: Option<u32>,
    pub ban_duration_ns: u64,
    pub add_headers: bool,
    pub error_message: Option<String>,
}

impl CompiledRateLimitPolicy {
    pub fn compile(config: &RateLimitConfig) -> Result<Self, RateLimitError> {
        config.validate()?;
        let trust_proxy = CompiledTrustProxy::compile(&config.trust_proxy)
            .map_err(|e| RateLimitError::InvalidTrustProxy(e.to_string()))?;
        Ok(Self {
            params: GcraParams::from_config(config.max_requests, config.window_ms, config.burst),
            allowlist: CompiledAllowlist::compile(&config.allowlist),
            trust_proxy,
            ban_threshold: config.ban_threshold,
            ban_duration_ns: config.ban_duration_ms.saturating_mul(1_000_000),
            add_headers: config.add_headers,
            error_message: config.error_message.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed {
        limit: u64,
        remaining: u64,
        reset_secs: u64,
        allowlisted: bool,
    },
    Limited {
        limit: u64,
        remaining: u64,
        reset_secs: u64,
        retry_after_secs: u64,
        banned: bool,
    },
}

impl RateLimitDecision {
    #[inline]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    pub fn headers(&self) -> Vec<(&'static str, String)> {
        match *self {
            Self::Allowed {
                limit,
                remaining,
                reset_secs,
                ..
            } => vec![
                ("x-ratelimit-limit", limit.to_string()),
                ("x-ratelimit-remaining", remaining.to_string()),
                ("x-ratelimit-reset", reset_secs.to_string()),
            ],
            Self::Limited {
                limit,
                remaining,
                reset_secs,
                retry_after_secs,
                ..
            } => vec![
                ("x-ratelimit-limit", limit.to_string()),
                ("x-ratelimit-remaining", remaining.to_string()),
                ("x-ratelimit-reset", reset_secs.to_string()),
                ("retry-after", retry_after_secs.to_string()),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BucketEntry {
    tat_ns: u64,
    violations: u32,
    banned_until_ns: u64,
}

#[derive(Debug)]
struct Shard {
    capacity: usize,
    entries: HashMap<String, BucketEntry>,
    order: VecDeque<String>,
    banned_order: VecDeque<String>,
}

impl Shard {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
            banned_order: VecDeque::new(),
        }
    }

    fn probe_expired(&mut self, from_banned: bool, now_ns: u64) -> bool {
        let probes = if from_banned {
            self.banned_order.len()
        } else {
            self.order.len()
        }
        .min(4);
        for _ in 0..probes {
            let Some(k) = (if from_banned {
                self.banned_order.pop_front()
            } else {
                self.order.pop_front()
            }) else {
                break;
            };
            if let Some(entry) = self.entries.get(&k) {
                if entry.banned_until_ns > now_ns {
                    self.banned_order.push_back(k);
                } else if entry.tat_ns <= now_ns {
                    self.entries.remove(&k);
                    return true;
                } else {
                    self.order.push_back(k);
                }
            }
        }
        false
    }

    fn evict_one(&mut self, now_ns: u64) {
        if self.entries.len() < self.capacity
            || self.probe_expired(false, now_ns)
            || self.probe_expired(true, now_ns)
        {
            return;
        }
        while let Some(oldest) = self.order.pop_front() {
            if let Some(entry) = self.entries.get(&oldest) {
                if entry.banned_until_ns > now_ns {
                    self.banned_order.push_back(oldest);
                    continue;
                }
                self.entries.remove(&oldest);
                return;
            }
        }
        while let Some(oldest) = self.banned_order.pop_front() {
            if self.entries.remove(&oldest).is_some() {
                return;
            }
        }
    }

    fn upsert(&mut self, key: &str, existed: bool, entry: BucketEntry, now_ns: u64) {
        if existed {
            if let Some(slot) = self.entries.get_mut(key) {
                *slot = entry;
            }
        } else {
            self.evict_one(now_ns);
            let owned = key.to_owned();
            self.order.push_back(owned.clone());
            self.entries.insert(owned, entry);
        }
    }
}

pub struct RateLimitStore {
    policy: CompiledRateLimitPolicy,
    shards: Vec<Mutex<Shard>>,
    hasher_state: RandomState,
    #[cfg(not(target_arch = "wasm32"))]
    epoch: std::time::Instant,
}

impl fmt::Debug for RateLimitStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimitStore")
            .field("policy", &self.policy)
            .field("shard_count", &self.shards.len())
            .finish()
    }
}

impl RateLimitStore {
    pub fn new(config: RateLimitConfig) -> Result<Self, RateLimitError> {
        let policy = CompiledRateLimitPolicy::compile(&config)?;
        let max_entries = config.max_entries.max(1);
        let shard_count = config.shards.clamp(1, max_entries);
        let (base_cap, rem) = (max_entries / shard_count, max_entries % shard_count);
        let shards = (0..shard_count)
            .map(|i| Mutex::new(Shard::new(base_cap + usize::from(i < rem))))
            .collect();
        Ok(Self {
            policy,
            shards,
            hasher_state: RandomState::new(),
            #[cfg(not(target_arch = "wasm32"))]
            epoch: std::time::Instant::now(),
        })
    }

    #[inline]
    pub fn policy(&self) -> &CompiledRateLimitPolicy {
        &self.policy
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| lock(s).entries.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn extract_client_ip<'a, I: IntoIterator<Item = (&'a str, &'a str)>>(
        &self,
        remote_addr: Option<&str>,
        encrypted: bool,
        headers: I,
    ) -> String {
        let ip = evaluate_forwarded(&self.policy.trust_proxy, remote_addr, encrypted, headers).ip;
        if ip.is_empty() {
            "unknown".to_owned()
        } else {
            ip
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn check(&self, key: &str) -> RateLimitDecision {
        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.check_at(key, now_ns)
    }

    pub fn check_at(&self, key: &str, now_ns: u64) -> RateLimitDecision {
        let p = self.policy.params;
        if self.policy.allowlist.is_allowed(key) {
            return RateLimitDecision::Allowed {
                limit: p.limit,
                remaining: p.limit,
                reset_secs: 0,
                allowlisted: true,
            };
        }
        let mut shard = lock(&self.shards[self.shard_index(key)]);
        let existing = shard.entries.get(key).copied();
        let mut entry = existing.unwrap_or(BucketEntry {
            tat_ns: now_ns,
            violations: 0,
            banned_until_ns: 0,
        });
        if entry.banned_until_ns > now_ns {
            let secs = (entry.banned_until_ns - now_ns)
                .div_ceil(1_000_000_000)
                .max(1);
            return RateLimitDecision::Limited {
                limit: p.limit,
                remaining: 0,
                reset_secs: secs,
                retry_after_secs: secs,
                banned: true,
            };
        }
        let new_tat = entry
            .tat_ns
            .max(now_ns)
            .saturating_add(p.emission_interval_ns);
        let allow_at = new_tat.saturating_sub(p.burst_tolerance_ns);
        if now_ns < allow_at {
            entry.violations = entry.violations.saturating_add(1);
            let mut banned = false;
            let mut retry_ns = allow_at - now_ns;
            let mut reset_ns = entry.tat_ns.saturating_sub(now_ns);
            if self
                .policy
                .ban_threshold
                .is_some_and(|t| entry.violations >= t)
            {
                banned = true;
                entry.banned_until_ns = now_ns.saturating_add(self.policy.ban_duration_ns);
                retry_ns = self.policy.ban_duration_ns;
                reset_ns = self.policy.ban_duration_ns;
            }
            shard.upsert(key, existing.is_some(), entry, now_ns);
            return RateLimitDecision::Limited {
                limit: p.limit,
                remaining: 0,
                reset_secs: reset_ns.div_ceil(1_000_000_000).max(1),
                retry_after_secs: retry_ns.div_ceil(1_000_000_000).max(1),
                banned,
            };
        }
        entry.tat_ns = new_tat;
        entry.violations = 0;
        entry.banned_until_ns = 0;
        shard.upsert(key, existing.is_some(), entry, now_ns);
        let remaining = now_ns
            .saturating_add(p.burst_tolerance_ns)
            .saturating_sub(new_tat)
            / p.emission_interval_ns;
        RateLimitDecision::Allowed {
            limit: p.limit,
            remaining,
            reset_secs: new_tat.saturating_sub(now_ns).div_ceil(1_000_000_000),
            allowlisted: false,
        }
    }

    #[inline]
    #[doc(hidden)]
    pub fn shard_index(&self, key: &str) -> usize {
        (self.hasher_state.hash_one(key) as usize) % self.shards.len()
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, RwLock};

    use cordis_core::lock::{lock, read, write};
    use cordis_core::{Context, Disposable, EventOptions};
    use ntex::http::StatusCode;
    use ntex::http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
    use ntex::service::{Ctx, Middleware, Service};
    use ntex::web::{HttpResponse, WebRequest, WebResponse};

    use crate::{
        HttpError, Request, Response, RouteDescriptor, RouteOptionValue, Server, ServerError,
        ServerRouteRequestEvent,
    };

    use super::{
        ROUTE_OPTION_RATE_LIMIT, RateLimitConfig, RateLimitDecision, RateLimitError,
        RateLimitRouteOverride, RateLimitStore,
    };

    const MAX_ROUTE_STORE_CACHE_ENTRIES: usize = 4096;

    pub type KeyExtractor = Arc<dyn Fn(&Request) -> String + Send + Sync>;
    pub type NtexKeyExtractor = Arc<dyn Fn(&ntex::http::RequestHead) -> String + Send + Sync>;

    pub struct RateLimitHandle {
        request_disposable: Mutex<Option<Disposable>>,
        route_disposable: Mutex<Option<Disposable>>,
    }

    impl RateLimitHandle {
        pub fn dispose(&self) {
            for slot in [&self.request_disposable, &self.route_disposable] {
                if let Some(d) = lock(slot).take() {
                    let _ = d.dispose_sync();
                }
            }
        }
    }

    struct RouteStoreCache(RwLock<HashMap<u64, Arc<RateLimitStore>>>);

    impl RouteStoreCache {
        fn resolve(
            &self,
            desc: &RouteDescriptor,
        ) -> Result<Option<Arc<RateLimitStore>>, ServerError> {
            if !matches!(
                desc.options.metadata.get(ROUTE_OPTION_RATE_LIMIT),
                Some(RouteOptionValue::Map(_))
            ) {
                return Ok(None);
            }
            if let Some(cached) = read(&self.0).get(&desc.id) {
                return Ok(Some(Arc::clone(cached)));
            }
            let Some(RateLimitRouteOverride::Custom(cfg)) =
                RateLimitRouteOverride::extract(&desc.options)
            else {
                return Ok(None);
            };
            let store = Arc::new(
                RateLimitStore::new(cfg).map_err(|e| ServerError::internal(e.to_string()))?,
            );
            let mut guard = write(&self.0);
            if guard.len() >= MAX_ROUTE_STORE_CACHE_ENTRIES {
                guard.clear();
            }
            Ok(Some(Arc::clone(guard.entry(desc.id).or_insert(store))))
        }
    }

    fn resolve_key(req: &Request, store: &RateLimitStore, ext: Option<&KeyExtractor>) -> String {
        ext.map_or_else(
            || req.with_headers(|h| store.extract_client_ip(req.remote_addr(), false, h.iter())),
            |f| f(req),
        )
    }

    fn apply_decision(
        store: &RateLimitStore,
        decision: &RateLimitDecision,
        res: &Response,
    ) -> Result<(), ServerError> {
        let add = store.policy().add_headers;
        match decision {
            RateLimitDecision::Allowed { .. } => {
                if add {
                    let hdrs = decision.headers();
                    res.with_headers_mut(|h| hdrs.into_iter().for_each(|(k, v)| h.set(k, v)));
                }
                Ok(())
            }
            RateLimitDecision::Limited { .. } => {
                let msg = store
                    .policy()
                    .error_message
                    .as_deref()
                    .unwrap_or("Too Many Requests");
                let mut err = HttpError::new(429, Some(msg)).with_code("TOO_MANY_REQUESTS");
                for (k, v) in decision.headers() {
                    if add || k == "retry-after" {
                        err = err.with_header(k, v);
                    }
                }
                Err(ServerError::Http(err))
            }
        }
    }

    pub fn register(
        ctx: &Context,
        config: RateLimitConfig,
    ) -> Result<RateLimitHandle, ServerError> {
        register_internal(ctx, config, None)
    }

    pub fn register_with_key_extractor(
        ctx: &Context,
        config: RateLimitConfig,
        key_extractor: KeyExtractor,
    ) -> Result<RateLimitHandle, ServerError> {
        register_internal(ctx, config, Some(key_extractor))
    }

    fn register_internal(
        ctx: &Context,
        config: RateLimitConfig,
        key_extractor: Option<KeyExtractor>,
    ) -> Result<RateLimitHandle, ServerError> {
        let global = Arc::new(
            RateLimitStore::new(config).map_err(|e| ServerError::internal(e.to_string()))?,
        );
        let server = ctx
            .get_named::<Server>("std:server")
            .ok_or_else(|| ServerError::internal("std:server service is not registered"))?;
        let cache = Arc::new(RouteStoreCache(RwLock::new(HashMap::new())));

        let (srv_req, ext_req) = (server.clone(), key_extractor.clone());
        let request_disposable = server.use_middleware(ctx, move |req, res, next| {
            let (server, store, ext) = (srv_req.clone(), Arc::clone(&global), ext_req.clone());
            Box::pin(async move {
                let defer = server
                    .match_http_route(&req, req.method())
                    .is_some_and(|d| {
                        matches!(
                            d.options.metadata.get(ROUTE_OPTION_RATE_LIMIT),
                            Some(RouteOptionValue::Bool(false) | RouteOptionValue::Map(_))
                        )
                    });
                if !defer {
                    let decision = store.check(&resolve_key(&req, &store, ext.as_ref()));
                    apply_decision(&store, &decision, &res)?;
                }
                match next().await {
                    Ok(inner) => inner,
                    Err(e) => Err(ServerError::from(e)),
                }
            })
        })?;

        let route_disposable = ctx
            .events()
            .on_cascade_async::<ServerRouteRequestEvent, _>(
                move |payload, next| {
                    let (cache, ext) = (Arc::clone(&cache), key_extractor.clone());
                    Box::pin(async move {
                        match cache.resolve(&payload.route) {
                            Ok(Some(store)) => {
                                let decision =
                                    store.check(&resolve_key(&payload.req, &store, ext.as_ref()));
                                if let Err(err) = apply_decision(&store, &decision, &payload.res) {
                                    return Ok(Err(err));
                                }
                            }
                            Ok(None) => {}
                            Err(err) => return Ok(Err(err)),
                        }
                        next().await
                    })
                },
                EventOptions::prepend(),
            )?;

        Ok(RateLimitHandle {
            request_disposable: Mutex::new(Some(request_disposable)),
            route_disposable: Mutex::new(Some(route_disposable)),
        })
    }

    #[derive(Clone)]
    pub struct RateLimitMiddleware {
        store: Arc<RateLimitStore>,
        key_extractor: Option<NtexKeyExtractor>,
    }

    impl RateLimitMiddleware {
        pub fn new(config: RateLimitConfig) -> Result<Self, RateLimitError> {
            Ok(Self {
                store: Arc::new(RateLimitStore::new(config)?),
                key_extractor: None,
            })
        }
        pub fn from_postcard(bytes: &[u8]) -> Result<Self, RateLimitError> {
            Self::new(RateLimitConfig::from_postcard(bytes)?)
        }
        pub fn with_key_extractor(mut self, extractor: NtexKeyExtractor) -> Self {
            self.key_extractor = Some(extractor);
            self
        }
        pub fn store(&self) -> &RateLimitStore {
            &self.store
        }
    }

    impl<S, St> Middleware<S, St> for RateLimitMiddleware {
        type Service = RateLimitMiddlewareService<S>;
        fn create(&self, _: &St, service: S) -> Self::Service {
            RateLimitMiddlewareService {
                service,
                store: Arc::clone(&self.store),
                key_extractor: self.key_extractor.clone(),
            }
        }
    }

    pub struct RateLimitMiddlewareService<S> {
        service: S,
        store: Arc<RateLimitStore>,
        key_extractor: Option<NtexKeyExtractor>,
    }

    fn apply_ntex_headers(res: &mut HttpResponse, headers: &[(&'static str, String)]) {
        let map = res.headers_mut();
        for (name, value) in headers {
            if let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                map.insert(n, v);
            }
        }
    }

    impl<S, St, In> Service<St, WebRequest<In>> for RateLimitMiddlewareService<S>
    where
        S: Service<St, WebRequest<In>, Res = WebResponse>,
    {
        type Res = WebResponse;
        type Error = S::Error;
        ntex::forward_ready!(St, service);
        ntex::forward_shutdown!(St, service);

        async fn call(
            &self,
            req: WebRequest<In>,
            ctx: Ctx<'_, Self, St>,
        ) -> Result<Self::Res, S::Error> {
            let key = match &self.key_extractor {
                Some(ext) => ext(req.head()),
                None => {
                    let peer = req.peer_addr().map(|a| a.ip().to_string());
                    let hdrs = req
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)));
                    self.store.extract_client_ip(peer.as_deref(), false, hdrs)
                }
            };
            let decision = self.store.check(&key);
            let add = self.store.policy().add_headers;
            match decision {
                RateLimitDecision::Allowed { .. } => {
                    let mut res = ctx.call(&self.service, req).await?;
                    if add {
                        apply_ntex_headers(res.response_mut(), &decision.headers());
                    }
                    Ok(res)
                }
                RateLimitDecision::Limited { .. } => {
                    let msg = self
                        .store
                        .policy()
                        .error_message
                        .as_deref()
                        .unwrap_or("Too Many Requests");
                    let body = HttpError::new(429, Some(msg))
                        .with_code("TOO_MANY_REQUESTS")
                        .to_json_bytes()
                        .unwrap_or_default();
                    let mut http_res = HttpResponse::new(StatusCode::TOO_MANY_REQUESTS);
                    http_res
                        .headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                    let hdrs: Vec<_> = decision
                        .headers()
                        .into_iter()
                        .filter(|(k, _)| add || *k == "retry-after")
                        .collect();
                    apply_ntex_headers(&mut http_res, &hdrs);
                    Ok(req.into_response(http_res.set_body(body.into())))
                }
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    KeyExtractor, NtexKeyExtractor, RateLimitHandle, RateLimitMiddleware,
    RateLimitMiddlewareService, register, register_with_key_extractor,
};
