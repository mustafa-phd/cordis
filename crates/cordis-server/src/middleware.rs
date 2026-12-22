//! Consolidated feature-gated server middlewares: `acl`, `cors`, `forwarded`, `rate_limit`.

#[cfg(feature = "acl")]
pub mod acl {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(untagged)]
    pub enum AllowedHosts {
        Any,
        List(Vec<String>),
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct AclConfig {
        pub allowed_hosts: Option<AllowedHosts>,
        pub deny_hosts: Vec<String>,
    }

    fn normalize_host(raw: &str) -> Option<String> {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() {
            return Some(String::new());
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (inner, after) = rest.split_once(']')?;
            if !after.is_empty() {
                let port = after.strip_prefix(':')?;
                port.parse::<u16>().ok()?;
            }
            let ip = inner.parse::<std::net::Ipv6Addr>().ok()?;
            return Some(ip.to_string());
        }
        if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
            return Some(ip.to_string());
        }
        if let Some((host, port)) = s.rsplit_once(':') {
            if host.contains(':') || port.parse::<u16>().is_err() {
                return None;
            }
            return Some(host.to_owned());
        }
        Some(s)
    }

    impl AclConfig {
        pub fn allows_host(&self, raw_host: &str) -> bool {
            let Some(host) = normalize_host(raw_host) else {
                return false;
            };
            let m = |pat: &str| {
                let Some(p) = normalize_host(pat) else {
                    return false;
                };
                p == "*"
                    || p == host
                    || p.strip_prefix("*.").is_some_and(|s| {
                        host.ends_with(s)
                            && host.len() > s.len()
                            && host.as_bytes()[host.len() - s.len() - 1] == b'.'
                    })
            };
            !self.deny_hosts.iter().any(|p| m(p))
                && match &self.allowed_hosts {
                    None | Some(AllowedHosts::Any) => true,
                    Some(AllowedHosts::List(list)) => list.iter().any(|p| m(p)),
                }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn register(
        ctx: &cordis_core::Context,
        config: AclConfig,
    ) -> Result<cordis_core::Disposable, cordis_core::CoreError> {
        let cfg = std::sync::Arc::new(config);
        ctx.events().on::<crate::ServerRouteCheckEvent, _>(
            move |p| {
                Ok((!cfg.allows_host(&p.req.header("host").unwrap_or_default())).then_some(true))
            },
            cordis_core::EventOptions::default(),
        )
    }
}

#[cfg(feature = "cors")]
pub mod cors {
    use serde::{Deserialize, Serialize};
    #[cfg(not(target_arch = "wasm32"))]
    use std::sync::Arc;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(untagged)]
    pub enum OriginPolicy {
        Any,
        Reflect,
        Exact(String),
        List(Vec<String>),
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct CorsConfig {
        pub origin: OriginPolicy,
        pub methods: Vec<String>,
        pub allowed_headers: Option<Vec<String>>,
        pub exposed_headers: Vec<String>,
        pub credentials: bool,
        pub max_age: Option<u32>,
        pub preflight_continue: bool,
        pub options_success_status: u16,
    }
    impl Default for CorsConfig {
        fn default() -> Self {
            Self {
                origin: OriginPolicy::Any,
                methods: ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"]
                    .map(str::to_owned)
                    .to_vec(),
                allowed_headers: None,
                exposed_headers: Vec::new(),
                credentials: false,
                max_age: None,
                preflight_continue: false,
                options_success_status: 204,
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn register(
        ctx: &cordis_core::Context,
        config: CorsConfig,
    ) -> Result<cordis_core::Disposable, crate::ServerError> {
        if config.credentials && matches!(config.origin, OriginPolicy::Any) {
            return Err(crate::ServerError::internal(
                "CORS credentials cannot be combined with wildcard origin '*'",
            ));
        }
        let cfg = Arc::new(config);
        ctx.events()
            .on_cascade_async::<crate::ServerRequestEvent, _>(
                move |p, next| {
                    let cfg = Arc::clone(&cfg);
                    Box::pin(async move {
                        let Some(allowed) =
                            p.req.header("origin").and_then(|o| match &cfg.origin {
                                OriginPolicy::Any => Some("*".into()),
                                OriginPolicy::Reflect => Some(o),
                                OriginPolicy::Exact(e) => (e == &o).then_some(o),
                                OriginPolicy::List(l) => l.contains(&o).then_some(o),
                            })
                        else {
                            return next().await;
                        };
                        p.res
                            .set_header("access-control-allow-origin", allowed.as_str());
                        if allowed != "*" {
                            p.res.append_header("vary", "Origin");
                        }
                        if cfg.credentials {
                            p.res.set_header("access-control-allow-credentials", "true");
                        }
                        if !cfg.exposed_headers.is_empty() {
                            p.res.set_header(
                                "access-control-expose-headers",
                                cfg.exposed_headers.join(", "),
                            );
                        }
                        if p.req.method() == "OPTIONS"
                            && p.req.header("access-control-request-method").is_some()
                        {
                            p.res
                                .set_header("access-control-allow-methods", cfg.methods.join(", "));
                            if let Some(ref ah) = cfg.allowed_headers {
                                p.res
                                    .set_header("access-control-allow-headers", ah.join(", "));
                            } else if let Some(rh) = p.req.header("access-control-request-headers")
                            {
                                p.res.set_header("access-control-allow-headers", rh);
                            }
                            if let Some(ma) = cfg.max_age {
                                p.res.set_header("access-control-max-age", ma.to_string());
                            }
                            if !cfg.preflight_continue {
                                p.res.status(cfg.options_success_status).bytes(Vec::new());
                                return Ok(Ok(()));
                            }
                        }
                        next().await
                    })
                },
                cordis_core::EventOptions::default(),
            )
            .map_err(crate::ServerError::from)
    }
}

#[cfg(feature = "forwarded")]
pub mod forwarded {
    use serde::{Deserialize, Serialize};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct IpRange(IpAddr, u8);

    impl IpRange {
        pub fn parse(cidr: &str) -> Option<Self> {
            let (ip_s, pfx) = match cidr.trim().split_once('/') {
                Some((i, p)) => (i, Some(p.parse::<u8>().ok()?)),
                None => (cidr.trim(), None),
            };
            let ip = normalize_ip(ip_s.parse::<IpAddr>().ok()?);
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let p = pfx.unwrap_or(max);
            (p <= max).then_some(Self(ip, p))
        }
        pub fn contains(self, ip: IpAddr) -> bool {
            match (self.0, normalize_ip(ip)) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    let m = u32::MAX.checked_shl(32 - u32::from(self.1)).unwrap_or(0);
                    (u32::from(a) & m) == (u32::from(b) & m)
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    let m = u128::MAX.checked_shl(128 - u32::from(self.1)).unwrap_or(0);
                    (u128::from(a) & m) == (u128::from(b) & m)
                }
                _ => false,
            }
        }
    }

    pub fn normalize_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        }
    }

    pub fn parse_ip(raw: &str) -> Option<IpAddr> {
        let s = raw.trim().trim_matches('"');
        if let Some(rest) = s.strip_prefix('[') {
            return rest
                .split(']')
                .next()?
                .parse::<Ipv6Addr>()
                .ok()
                .map(|v| normalize_ip(IpAddr::V6(v)));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Some(normalize_ip(ip));
        }
        let (h, p) = s.rsplit_once(':')?;
        p.parse::<u16>().ok()?;
        h.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(untagged)]
    pub enum TrustProxyConfig {
        #[default]
        None,
        All(bool),
        Hops(usize),
        Ranges(Vec<String>),
    }

    impl TrustProxyConfig {
        pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
            let mut client = normalize_ip(peer_ip);
            let trusted = |ip: IpAddr, hop: usize| match self {
                Self::None | Self::All(false) => false,
                Self::All(true) => true,
                Self::Hops(n) => hop < *n,
                Self::Ranges(list) => list.iter().any(|e| {
                    let cidrs: &[&str] = match e.trim().to_ascii_lowercase().as_str() {
                        "loopback" => &["127.0.0.0/8", "::1/128"],
                        "linklocal" => &["169.254.0.0/16", "fe80::/10"],
                        "uniquelocal" => {
                            &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
                        }
                        other => return IpRange::parse(other).is_some_and(|r| r.contains(ip)),
                    };
                    cidrs
                        .iter()
                        .filter_map(|c| IpRange::parse(c))
                        .any(|r| r.contains(ip))
                }),
            };
            if !trusted(client, 0) {
                return client;
            }
            let Some(xff) = xff else { return client };
            for (i, ip) in xff.split(',').filter_map(parse_ip).rev().enumerate() {
                client = ip;
                if !trusted(ip, i + 1) {
                    break;
                }
            }
            client
        }
    }
}

#[cfg(feature = "rate-limit")]
pub mod rate_limit {
    use std::collections::HashMap;
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    #[cfg(not(target_arch = "wasm32"))]
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use cordis_core::lock::lock;
    use serde::{Deserialize, Serialize};

    use super::forwarded::TrustProxyConfig;
    #[cfg(not(target_arch = "wasm32"))]
    use super::forwarded::parse_ip;

    const SHARD_COUNT: usize = 16;
    const NONE: usize = usize::MAX;

    struct Slot {
        key: String,
        count: u64,
        expires_at: Instant,
        prev: usize,
        next: usize,
    }

    struct Shard {
        cap: usize,
        map: HashMap<String, usize>,
        slots: Vec<Slot>,
        head: usize,
        tail: usize,
    }

    impl Shard {
        fn new(cap: usize) -> Self {
            Self {
                cap: cap.max(1),
                map: HashMap::new(),
                slots: Vec::new(),
                head: NONE,
                tail: NONE,
            }
        }

        fn push_tail(&mut self, idx: usize) {
            self.slots[idx].prev = self.tail;
            self.slots[idx].next = NONE;
            if self.tail != NONE {
                self.slots[self.tail].next = idx;
            } else {
                self.head = idx;
            }
            self.tail = idx;
        }

        fn move_to_tail(&mut self, idx: usize) {
            if self.tail == idx {
                return;
            }
            let prev = self.slots[idx].prev;
            let next = self.slots[idx].next;
            if prev != NONE {
                self.slots[prev].next = next;
            } else {
                self.head = next;
            }
            if next != NONE {
                self.slots[next].prev = prev;
            } else {
                self.tail = prev;
            }
            self.push_tail(idx);
        }

        fn check(
            &mut self,
            key: &str,
            now: Instant,
            max: u64,
            window: Duration,
        ) -> RateLimitResult {
            let idx = if let Some(&idx) = self.map.get(key) {
                if now >= self.slots[idx].expires_at {
                    self.slots[idx].count = 0;
                    self.slots[idx].expires_at = now + window;
                    self.move_to_tail(idx);
                }
                idx
            } else if self.slots.len() < self.cap {
                let idx = self.slots.len();
                let owned = key.to_owned();
                self.slots.push(Slot {
                    key: owned.clone(),
                    count: 0,
                    expires_at: now + window,
                    prev: NONE,
                    next: NONE,
                });
                self.push_tail(idx);
                self.map.insert(owned, idx);
                idx
            } else {
                let idx = self.head;
                let owned = key.to_owned();
                let old_key = std::mem::replace(&mut self.slots[idx].key, owned.clone());
                self.map.remove(&old_key);
                self.map.insert(owned, idx);
                self.slots[idx].count = 0;
                self.slots[idx].expires_at = now + window;
                self.move_to_tail(idx);
                idx
            };

            let slot = &mut self.slots[idx];
            let reset_secs = slot
                .expires_at
                .saturating_duration_since(now)
                .as_secs()
                .max(1);
            let allowed = slot.count < max;
            if allowed {
                slot.count += 1;
            }
            RateLimitResult {
                allowed,
                limit: max,
                remaining: max.saturating_sub(slot.count),
                reset_secs,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct RateLimitConfig {
        pub max: u64,
        pub window_ms: u64,
        pub max_keys: usize,
        pub add_headers: bool,
        pub error_message: String,
        pub trust_proxy: TrustProxyConfig,
    }
    impl Default for RateLimitConfig {
        fn default() -> Self {
            Self {
                max: 100,
                window_ms: 60_000,
                max_keys: 10_000,
                add_headers: true,
                error_message: "Too Many Requests".into(),
                trust_proxy: TrustProxyConfig::None,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RateLimitResult {
        pub allowed: bool,
        pub limit: u64,
        pub remaining: u64,
        pub reset_secs: u64,
    }

    pub struct RateLimitStore {
        max: u64,
        window: Duration,
        hasher: RandomState,
        shards: [Mutex<Shard>; SHARD_COUNT],
    }
    impl RateLimitStore {
        pub fn new(config: &RateLimitConfig) -> Self {
            let total = config.max_keys.max(1);
            let base = total / SHARD_COUNT;
            let rem = total % SHARD_COUNT;
            let shards = std::array::from_fn(|i| {
                let cap = (base + usize::from(i < rem)).max(1);
                Mutex::new(Shard::new(cap))
            });
            Self {
                max: config.max,
                window: Duration::from_millis(config.window_ms.max(1)),
                hasher: RandomState::new(),
                shards,
            }
        }
        pub fn check(&self, key: &str) -> RateLimitResult {
            let now = Instant::now();
            let shard_idx = (self.hasher.hash_one(key) as usize) & (SHARD_COUNT - 1);
            lock(&self.shards[shard_idx]).check(key, now, self.max, self.window)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn register(
        ctx: &cordis_core::Context,
        config: RateLimitConfig,
    ) -> Result<cordis_core::Disposable, crate::ServerError> {
        let store = Arc::new((RateLimitStore::new(&config), config));
        ctx.events()
            .on_cascade_async::<crate::ServerRequestEvent, _>(
                move |p, next| {
                    let st = Arc::clone(&store);
                    Box::pin(async move {
                        if st.1.max == 0 {
                            return next().await;
                        }
                        let xff = p.req.header("x-forwarded-for");
                        let key = p
                            .req
                            .remote_addr()
                            .and_then(parse_ip)
                            .map(|ip| {
                                st.1.trust_proxy
                                    .resolve_client_ip(ip, xff.as_deref())
                                    .to_string()
                            })
                            .unwrap_or_else(|| "unknown".into());
                        let r = st.0.check(&key);
                        if r.allowed {
                            if st.1.add_headers {
                                p.res
                                    .set_header("x-ratelimit-limit", r.limit.to_string())
                                    .set_header("x-ratelimit-remaining", r.remaining.to_string())
                                    .set_header("x-ratelimit-reset", r.reset_secs.to_string());
                            }
                            return next().await;
                        }
                        let mut err = crate::HttpError::new(429, Some(st.1.error_message.clone()))
                            .with_code("RATE_LIMITED");
                        if st.1.add_headers {
                            err.headers.extend([
                                ("x-ratelimit-limit".into(), r.limit.to_string()),
                                ("x-ratelimit-remaining".into(), "0".into()),
                                ("retry-after".into(), r.reset_secs.to_string()),
                            ]);
                        }
                        Ok(Err(err.into()))
                    })
                },
                cordis_core::EventOptions::default(),
            )
            .map_err(crate::ServerError::from)
    }
}
