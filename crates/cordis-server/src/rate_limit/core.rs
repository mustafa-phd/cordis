//! Pure-Rust, `wasm32-unknown-unknown`-compatible O(1) GCRA rate-limit store with
//! sharded bounded FIFO eviction, CIDR/exact allowlist matching, and `forwarded` IP extraction.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::sync::Mutex;

use cordis_core::lock::lock;

use crate::forwarded::{
    Cidr, CidrTrie, CompiledTrustProxy, evaluate as evaluate_forwarded, expand_named_subnet,
    parse_ip,
};

use super::config::{RateLimitConfig, RateLimitError};

/// Precomputed nanosecond GCRA parameters derived from [`RateLimitConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcraParams {
    /// Burst capacity (reported as `X-RateLimit-Limit`).
    pub limit: u64,
    /// Emission interval `T` in nanoseconds between single cells.
    pub emission_interval_ns: u64,
    /// Burst tolerance `tau = limit * T` in nanoseconds.
    pub burst_tolerance_ns: u64,
}

impl GcraParams {
    /// Computes [`GcraParams`] from `max_requests`, `window_ms`, and optional `burst`.
    pub fn from_config(max_requests: u64, window_ms: u64, burst: Option<u64>) -> Self {
        let window_ns = window_ms.saturating_mul(1_000_000);
        let emission_interval_ns = (window_ns / max_requests.max(1)).max(1);
        let limit = burst.unwrap_or(max_requests).max(1);
        let burst_tolerance_ns = emission_interval_ns.saturating_mul(limit);
        Self {
            limit,
            emission_interval_ns,
            burst_tolerance_ns,
        }
    }
}

/// Compiled allowlist supporting both O(1) exact key matches and CIDR/IP/named-subnet matching.
#[derive(Debug, Clone, Default)]
pub struct CompiledAllowlist {
    exact_keys: HashSet<String>,
    cidr_trie: CidrTrie,
}

impl CompiledAllowlist {
    /// Compiles string entries into exact keys and [`CidrTrie`] prefixes.
    pub fn compile(entries: &[String]) -> Self {
        let mut exact_keys = HashSet::new();
        let mut cidr_trie = CidrTrie::new();

        for entry in entries {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(preset) = expand_named_subnet(trimmed) {
                for &cidr in preset {
                    cidr_trie.insert(cidr);
                }
            } else if let Ok(cidr) = Cidr::parse(trimmed) {
                cidr_trie.insert(cidr);
                exact_keys.insert(trimmed.to_owned());
            } else {
                exact_keys.insert(trimmed.to_owned());
            }
        }

        Self {
            exact_keys,
            cidr_trie,
        }
    }

    /// Returns `true` if `key` matches any exact allowlist entry or CIDR/IP prefix.
    #[inline]
    pub fn is_allowed(&self, key: &str) -> bool {
        if self.exact_keys.contains(key) {
            return true;
        }
        if !self.cidr_trie.is_empty()
            && let Some(ip) = parse_ip(key)
        {
            return self.cidr_trie.contains(ip);
        }
        false
    }
}

/// Compiled rate-limit policy ready for O(1) per-request evaluation.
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
    /// Validates and compiles a [`RateLimitConfig`].
    pub fn compile(config: &RateLimitConfig) -> Result<Self, RateLimitError> {
        config.validate()?;
        let trust_proxy = CompiledTrustProxy::compile(&config.trust_proxy)
            .map_err(|err| RateLimitError::InvalidTrustProxy(err.to_string()))?;
        let params = GcraParams::from_config(config.max_requests, config.window_ms, config.burst);
        let allowlist = CompiledAllowlist::compile(&config.allowlist);
        Ok(Self {
            params,
            allowlist,
            trust_proxy,
            ban_threshold: config.ban_threshold,
            ban_duration_ns: config.ban_duration_ms.saturating_mul(1_000_000),
            add_headers: config.add_headers,
            error_message: config.error_message.clone(),
        })
    }
}

/// Outcome of a single GCRA rate-limit check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Request is permitted.
    Allowed {
        limit: u64,
        remaining: u64,
        reset_secs: u64,
        allowlisted: bool,
    },
    /// Request exceeded the quota or hit a temporary ban.
    Limited {
        limit: u64,
        remaining: u64,
        reset_secs: u64,
        retry_after_secs: u64,
        banned: bool,
    },
}

impl RateLimitDecision {
    /// Returns `true` when the request is allowed.
    #[inline]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    /// Builds standard `X-RateLimit-*` (and `Retry-After` on rejection) response headers.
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
    /// Theoretical Arrival Time (TAT) in nanoseconds since epoch.
    tat_ns: u64,
    /// Consecutive rate-limit violations since last allowed request.
    violations: u32,
    /// Nanosecond timestamp until which the key is temporarily banned (`0` = not banned).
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

    /// Evicts one entry in O(1) amortized time when at capacity, preferring already-expired
    /// entries and protecting active temporary bans from FIFO flooding.
    fn evict_one(&mut self, now_ns: u64) {
        if self.entries.len() < self.capacity {
            return;
        }
        // 1. Probe up to 4 oldest regular entries to prefer evicting expired cells first,
        //    migrating any active bans into `banned_order`.
        let order_probes = self.order.len().min(4);
        for _ in 0..order_probes {
            let Some(candidate) = self.order.pop_front() else {
                break;
            };
            if let Some(entry) = self.entries.get(&candidate) {
                if entry.banned_until_ns > now_ns {
                    self.banned_order.push_back(candidate);
                } else if entry.tat_ns <= now_ns {
                    self.entries.remove(&candidate);
                    return;
                } else {
                    self.order.push_back(candidate);
                }
            }
        }
        // 2. Probe up to 4 oldest banned entries to reclaim expired bans/records.
        let banned_probes = self.banned_order.len().min(4);
        for _ in 0..banned_probes {
            let Some(candidate) = self.banned_order.pop_front() else {
                break;
            };
            if let Some(entry) = self.entries.get(&candidate) {
                if entry.banned_until_ns > now_ns {
                    self.banned_order.push_back(candidate);
                } else if entry.tat_ns <= now_ns {
                    self.entries.remove(&candidate);
                    return;
                } else {
                    self.order.push_back(candidate);
                }
            }
        }
        // 3. Evict the oldest non-banned entry from `order`, migrating active bans to `banned_order`.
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
        // 4. Only when `order` is empty, evict the oldest entry from `banned_order`
        //    so `entries.len() <= capacity` always holds.
        while let Some(oldest) = self.banned_order.pop_front() {
            if self.entries.remove(&oldest).is_some() {
                return;
            }
        }
    }
}

/// Sharded, bounded-memory O(1) GCRA rate-limit store.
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

use std::fmt;

impl RateLimitStore {
    /// Compiles `config` and constructs a sharded [`RateLimitStore`].
    pub fn new(config: RateLimitConfig) -> Result<Self, RateLimitError> {
        let policy = CompiledRateLimitPolicy::compile(&config)?;
        let max_entries = config.max_entries.max(1);
        let shard_count = config.shards.clamp(1, max_entries);
        let base_cap = max_entries / shard_count;
        let rem = max_entries % shard_count;

        let mut shards = Vec::with_capacity(shard_count);
        for i in 0..shard_count {
            let cap = base_cap + usize::from(i < rem);
            shards.push(Mutex::new(Shard::new(cap)));
        }

        Ok(Self {
            policy,
            shards,
            hasher_state: RandomState::new(),
            #[cfg(not(target_arch = "wasm32"))]
            epoch: std::time::Instant::now(),
        })
    }

    /// Returns a reference to the compiled policy.
    #[inline]
    pub fn policy(&self) -> &CompiledRateLimitPolicy {
        &self.policy
    }

    /// Returns the total number of currently tracked keys across all shards.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| lock(s).entries.len()).sum()
    }

    /// Returns `true` if no keys are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Resolves the client IP key using [`crate::forwarded::evaluate`] against the compiled
    /// `trust_proxy` policy.
    pub fn extract_client_ip<'a, I>(
        &self,
        remote_addr: Option<&str>,
        encrypted: bool,
        headers: I,
    ) -> String
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let eval = evaluate_forwarded(&self.policy.trust_proxy, remote_addr, encrypted, headers);
        if eval.ip.is_empty() {
            "unknown".to_owned()
        } else {
            eval.ip
        }
    }

    /// Checks and updates the GCRA cell for `key` at the current monotonic timestamp.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn check(&self, key: &str) -> RateLimitDecision {
        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.check_at(key, now_ns)
    }

    /// Checks and updates the GCRA cell for `key` at an explicit nanosecond timestamp `now_ns`.
    ///
    /// Executes in O(1) time and O(1) bounded memory on both native and `wasm32` targets.
    pub fn check_at(&self, key: &str, now_ns: u64) -> RateLimitDecision {
        let params = self.policy.params;

        if self.policy.allowlist.is_allowed(key) {
            return RateLimitDecision::Allowed {
                limit: params.limit,
                remaining: params.limit,
                reset_secs: 0,
                allowlisted: true,
            };
        }

        let shard_idx = self.shard_index(key);
        let mut shard = lock(&self.shards[shard_idx]);

        let existing = shard.entries.get(key).copied();
        let mut entry = existing.unwrap_or(BucketEntry {
            tat_ns: now_ns,
            violations: 0,
            banned_until_ns: 0,
        });

        // Active temporary ban check.
        if entry.banned_until_ns > now_ns {
            let retry_ns = entry.banned_until_ns - now_ns;
            let retry_secs = ns_to_ceil_secs(retry_ns).max(1);
            return RateLimitDecision::Limited {
                limit: params.limit,
                remaining: 0,
                reset_secs: retry_secs,
                retry_after_secs: retry_secs,
                banned: true,
            };
        }

        let tat = entry.tat_ns.max(now_ns);
        let new_tat = tat.saturating_add(params.emission_interval_ns);
        let allow_at = new_tat.saturating_sub(params.burst_tolerance_ns);

        if now_ns < allow_at {
            entry.violations = entry.violations.saturating_add(1);
            let mut banned = false;
            let mut retry_ns = allow_at - now_ns;
            let mut reset_ns = entry.tat_ns.saturating_sub(now_ns);

            if let Some(threshold) = self.policy.ban_threshold
                && entry.violations >= threshold
            {
                banned = true;
                entry.banned_until_ns = now_ns.saturating_add(self.policy.ban_duration_ns);
                retry_ns = self.policy.ban_duration_ns;
                reset_ns = self.policy.ban_duration_ns;
            }

            if existing.is_some() {
                if let Some(slot) = shard.entries.get_mut(key) {
                    *slot = entry;
                }
            } else {
                shard.evict_one(now_ns);
                let owned = key.to_owned();
                shard.order.push_back(owned.clone());
                shard.entries.insert(owned, entry);
            }

            return RateLimitDecision::Limited {
                limit: params.limit,
                remaining: 0,
                reset_secs: ns_to_ceil_secs(reset_ns).max(1),
                retry_after_secs: ns_to_ceil_secs(retry_ns).max(1),
                banned,
            };
        }

        // Request allowed: advance TAT and reset violation/ban state.
        entry.tat_ns = new_tat;
        entry.violations = 0;
        entry.banned_until_ns = 0;

        if existing.is_some() {
            if let Some(slot) = shard.entries.get_mut(key) {
                *slot = entry;
            }
        } else {
            shard.evict_one(now_ns);
            let owned = key.to_owned();
            shard.order.push_back(owned.clone());
            shard.entries.insert(owned, entry);
        }

        let remaining_ns = now_ns
            .saturating_add(params.burst_tolerance_ns)
            .saturating_sub(new_tat);
        let remaining = remaining_ns / params.emission_interval_ns;
        let reset_ns = new_tat.saturating_sub(now_ns);

        RateLimitDecision::Allowed {
            limit: params.limit,
            remaining,
            reset_secs: ns_to_ceil_secs(reset_ns),
            allowlisted: false,
        }
    }

    #[inline]
    #[doc(hidden)]
    pub fn shard_index(&self, key: &str) -> usize {
        (self.hasher_state.hash_one(key) as usize) % self.shards.len()
    }
}

#[inline]
fn ns_to_ceil_secs(ns: u64) -> u64 {
    ns.div_ceil(1_000_000_000)
}
