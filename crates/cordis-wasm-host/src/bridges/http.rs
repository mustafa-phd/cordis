#[cfg(feature = "http-bridge")]
use super::routing::{ContextMethodFn, build_context_routed_service};
use super::routing::{MethodFn, build_routed_service};
use crate::abi::{HttpRpcRequest, HttpRpcResponse, SERVICE_HTTP, decode_postcard, encode_postcard};
use crate::host::{
    OutboundHostMatcher, WasmRpcCallerContext, WasmRpcService, format_capability_denial,
};
#[cfg(feature = "http-bridge")]
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::{Host, Url};

/// Async handler callback invoked by [`http_rpc_service`] for outbound HTTP requests.
pub type HttpRpcExecutor = Arc<
    dyn Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed by an async HTTP executor.
///
/// Supported methods:
/// - `"request"`: [`HttpRpcRequest`] -> [`HttpRpcResponse`]
pub fn http_rpc_service<F>(executor: F) -> WasmRpcService
where
    F: Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
{
    let executor: HttpRpcExecutor = Arc::new(executor);
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "request",
        Arc::new(move |payload| {
            let executor = Arc::clone(&executor);
            Box::pin(async move {
                let req: HttpRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let resp = executor(req).await?;
                encode_postcard(&resp).map_err(|err| err.to_string())
            })
        }),
    );
    build_routed_service(SERVICE_HTTP, routes)
}

/// Default maximum HTTP redirect hops permitted by [`WasmHttpPolicy`].
pub const DEFAULT_MAX_HTTP_REDIRECTS: usize = 5;

/// Default TTL for cached validated DNS lookups in [`WasmHttpPolicy`] (30 seconds).
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(30);

/// Default maximum number of `(host, port)` entries stored in [`WasmHttpPolicy`]'s DNS cache.
pub const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 256;

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    addrs: Arc<[SocketAddr]>,
    expires_at: Instant,
    generation: u64,
}

#[derive(Debug, Default)]
struct DnsCacheInner {
    entries: HashMap<(String, u16), DnsCacheEntry>,
    order: VecDeque<((String, u16), u64, Instant)>,
    next_gen: u64,
}

#[derive(Debug)]
struct DnsCache {
    ttl: Duration,
    max_entries: usize,
    inner: Mutex<DnsCacheInner>,
}

impl DnsCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries,
            inner: Mutex::new(DnsCacheInner::default()),
        }
    }

    fn get(&self, host: &str, port: u16, now: Instant) -> Option<Vec<SocketAddr>> {
        if self.max_entries == 0 || self.ttl.is_zero() {
            return None;
        }
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (host.to_owned(), port);
        if let Some(entry) = inner.entries.get(&key) {
            if entry.expires_at > now {
                return Some(entry.addrs.to_vec());
            }
            inner.entries.remove(&key);
        }
        None
    }

    fn insert(&self, host: String, port: u16, addrs: &[SocketAddr], now: Instant) {
        if self.max_entries == 0 || self.ttl.is_zero() || addrs.is_empty() {
            return;
        }
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Evict expired entries from the front of the insertion queue (amortized O(1)).
        while let Some((_, _, front_exp)) = inner.order.front() {
            if *front_exp <= now {
                let Some((k, g, _)) = inner.order.pop_front() else {
                    break;
                };
                if inner.entries.get(&k).is_some_and(|e| e.generation == g) {
                    inner.entries.remove(&k);
                }
            } else {
                break;
            }
        }

        let key = (host, port);
        if !inner.entries.contains_key(&key) {
            while inner.entries.len() >= self.max_entries {
                let Some((k, g, _)) = inner.order.pop_front() else {
                    break;
                };
                if inner.entries.get(&k).is_some_and(|e| e.generation == g) {
                    inner.entries.remove(&k);
                }
            }
        }

        inner.next_gen = inner.next_gen.wrapping_add(1);
        let generation = inner.next_gen;
        let expires_at = now + self.ttl;
        inner.entries.insert(
            key.clone(),
            DnsCacheEntry {
                addrs: Arc::from(addrs),
                expires_at,
                generation,
            },
        );
        inner.order.push_back((key, generation, expires_at));

        // Prevent stale queue entries from growing unbounded on repeated overwrites of the same key.
        let max_queue_len = self.max_entries.saturating_mul(2).max(4);
        while inner.order.len() > max_queue_len {
            let Some((k, g, _)) = inner.order.front() else {
                break;
            };
            if inner.entries.get(k).is_some_and(|e| e.generation == *g) {
                break;
            }
            inner.order.pop_front();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len()
    }
}

/// Outbound HTTP SSRF protection and host allowlist policy enforced by
/// [`http_client_rpc_service`] and [`http_client_rpc_service_with_policy`].
///
/// By default:
/// - Only `http` and `https` schemes are permitted.
/// - Loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC 1918 private networks, link-local
///   (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, unspecified,
///   IPv4-mapped IPv6 (`::ffff:a.b.c.d`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`),
///   6to4 (`2002::/16`), Teredo (`2001::/32`), deprecated site-local (`fec0::/10`),
///   and discard-only (`100::/64`) addresses are rejected.
/// - Redirects are handled manually and re-validated on every hop up to `max_redirects` (5).
/// - Validated domain DNS lookups are cached in a bounded O(1) TTL cache and pinned onto
///   outbound requests so the transport dials the validated `SocketAddr` directly.
#[derive(Debug, Clone)]
pub struct WasmHttpPolicy {
    /// Whether RFC 1918 private, link-local, CGNAT, and unique-local IPv6 targets are allowed.
    pub allow_private_ips: bool,
    /// Whether loopback (`127.0.0.0/8`, `::1`, `localhost`) targets are allowed.
    pub allow_loopback: bool,
    /// Lowercase URL schemes permitted for outbound requests (default: `http`, `https`).
    pub allowed_schemes: HashSet<String>,
    /// Maximum number of HTTP redirect hops followed per request (default: 5).
    pub max_redirects: usize,
    /// Optional host-level [`OutboundHostMatcher`] intersected with each plugin's manifest
    /// `allowed_outbound_hosts`.
    pub allowed_hosts: Option<OutboundHostMatcher>,
    /// TTL for cached validated DNS lookups (`Duration::ZERO` disables caching).
    pub dns_cache_ttl: Duration,
    /// Maximum number of `(host, port)` entries in the bounded DNS cache (`0` disables caching).
    pub dns_cache_max_entries: usize,
    dns_cache: Arc<DnsCache>,
}

impl Default for WasmHttpPolicy {
    fn default() -> Self {
        let mut allowed_schemes = HashSet::with_capacity(2);
        allowed_schemes.insert("http".to_owned());
        allowed_schemes.insert("https".to_owned());
        Self {
            allow_private_ips: false,
            allow_loopback: false,
            allowed_schemes,
            max_redirects: DEFAULT_MAX_HTTP_REDIRECTS,
            allowed_hosts: None,
            dns_cache_ttl: DEFAULT_DNS_CACHE_TTL,
            dns_cache_max_entries: DEFAULT_DNS_CACHE_MAX_ENTRIES,
            dns_cache: Arc::new(DnsCache::new(
                DEFAULT_DNS_CACHE_TTL,
                DEFAULT_DNS_CACHE_MAX_ENTRIES,
            )),
        }
    }
}

impl WasmHttpPolicy {
    /// Creates a [`WasmHttpPolicy`] with secure SSRF defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets whether private/link-local/CGNAT IPs are allowed.
    pub fn with_allow_private_ips(mut self, allow: bool) -> Self {
        self.allow_private_ips = allow;
        self
    }

    /// Sets whether loopback targets (`127.0.0.0/8`, `::1`, `localhost`) are allowed.
    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Replaces the set of permitted URL schemes (normalized to lowercase).
    pub fn with_allowed_schemes<I, S>(mut self, schemes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_schemes = schemes
            .into_iter()
            .map(|s| s.into().to_ascii_lowercase())
            .collect();
        self
    }

    /// Sets the maximum number of HTTP redirect hops permitted per request.
    pub fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Attaches a host-level [`OutboundHostMatcher`] intersected with per-plugin allowlists.
    pub fn with_allowed_hosts(mut self, matcher: OutboundHostMatcher) -> Self {
        self.allowed_hosts = Some(matcher);
        self
    }

    /// Sets the TTL for cached validated DNS lookups (`Duration::ZERO` disables caching).
    pub fn with_dns_cache_ttl(mut self, ttl: Duration) -> Self {
        self.dns_cache_ttl = ttl;
        self.dns_cache = Arc::new(DnsCache::new(ttl, self.dns_cache_max_entries));
        self
    }

    /// Sets the maximum number of `(host, port)` entries in the bounded DNS cache (`0` disables caching).
    pub fn with_dns_cache_max_entries(mut self, max_entries: usize) -> Self {
        self.dns_cache_max_entries = max_entries;
        self.dns_cache = Arc::new(DnsCache::new(self.dns_cache_ttl, max_entries));
        self
    }

    /// Checks whether `ip` is permitted by this policy, returning `Err(reason)` if blocked.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), String> {
        if let Some(kind) = classify_forbidden_ip(ip, self) {
            return Err(format!(
                "ssrf protection denied outbound request to {kind} IP address {ip}"
            ));
        }
        Ok(())
    }

    /// Parses and validates `raw_url` against scheme rules, host-level & per-plugin manifest
    /// `allowed_outbound_hosts`, and resolved IP SSRF checks (zero regex).
    pub async fn validate_url(
        &self,
        raw_url: &str,
        caller: &WasmRpcCallerContext,
    ) -> Result<Url, String> {
        self.validate_and_resolve_url(raw_url, caller)
            .await
            .map(|(url, _)| url)
    }

    /// Parses, validates, and resolves `raw_url`, returning both the parsed [`Url`] and the
    /// validated [`SocketAddr`] list to pin onto the outbound HTTP transport (preventing
    /// DNS-rebinding TOCTOU and avoiding a second DNS lookup).
    pub async fn validate_and_resolve_url(
        &self,
        raw_url: &str,
        caller: &WasmRpcCallerContext,
    ) -> Result<(Url, Vec<SocketAddr>), String> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err("http request url must be non-empty".to_owned());
        }
        let parsed = Url::parse(trimmed)
            .map_err(|err| format!("invalid outbound http url \"{trimmed}\": {err}"))?;

        let scheme = parsed.scheme();
        if !self.allowed_schemes.contains(scheme) {
            return Err(format!(
                "ssrf protection denied outbound request with forbidden scheme \"{scheme}\""
            ));
        }

        let Some(host) = parsed.host() else {
            return Err(format!(
                "invalid outbound http url \"{trimmed}\": missing host"
            ));
        };

        if let Some(ref host_matcher) = self.allowed_hosts
            && !host_matcher.is_allowed(&parsed)
        {
            let target = parsed.host_str().unwrap_or(trimmed);
            return Err(format_capability_denial(
                caller.plugin_name(),
                "outbound host",
                target,
                "allowed_outbound_hosts",
            ));
        }
        caller.check_outbound_host(&parsed)?;

        let port = parsed.port_or_known_default().unwrap_or(80);
        let validated_addrs = match host {
            Host::Ipv4(ipv4) => {
                let ip = IpAddr::V4(ipv4);
                self.check_ip(ip)?;
                vec![SocketAddr::new(ip, port)]
            }
            Host::Ipv6(ipv6) => {
                let ip = IpAddr::V6(ipv6);
                self.check_ip(ip)?;
                vec![SocketAddr::new(ip, port)]
            }
            Host::Domain(domain) => {
                let normalized_domain = normalize_domain_host(domain);
                if !self.allow_loopback && is_localhost_domain(normalized_domain.as_ref()) {
                    return Err(format!(
                        "ssrf protection denied outbound request to loopback host \"{domain}\""
                    ));
                }
                let now = Instant::now();
                if let Some(cached) = self.dns_cache.get(normalized_domain.as_ref(), port, now) {
                    for addr in &cached {
                        self.check_ip(addr.ip())?;
                    }
                    cached
                } else {
                    let addrs = tokio::net::lookup_host((domain, port))
                        .await
                        .map_err(|err| {
                            format!("failed to resolve outbound host \"{domain}\": {err}")
                        })?;
                    let mut resolved = Vec::new();
                    for addr in addrs {
                        self.check_ip(addr.ip())?;
                        resolved.push(addr);
                    }
                    if resolved.is_empty() {
                        return Err(format!(
                            "failed to resolve outbound host \"{domain}\": no addresses returned"
                        ));
                    }
                    self.dns_cache.insert(
                        normalized_domain.into_owned(),
                        port,
                        &resolved,
                        Instant::now(),
                    );
                    resolved
                }
            }
        };

        Ok((parsed, validated_addrs))
    }
}

fn normalize_domain_host(domain: &str) -> Cow<'_, str> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

fn is_localhost_domain(normalized_lower_domain: &str) -> bool {
    normalized_lower_domain == "localhost" || normalized_lower_domain.ends_with(".localhost")
}

fn classify_forbidden_ipv4(ip: Ipv4Addr, policy: &WasmHttpPolicy) -> Option<&'static str> {
    let octets = ip.octets();
    if ip.is_unspecified() || octets[0] == 0 {
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return (!policy.allow_loopback).then_some("loopback");
    }
    if ip.is_link_local() {
        return (!policy.allow_private_ips).then_some("link-local");
    }
    if ip.is_private() {
        return (!policy.allow_private_ips).then_some("private");
    }
    // RFC 6598 Carrier-Grade NAT: 100.64.0.0/10
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return (!policy.allow_private_ips).then_some("cgnat");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    if ip.is_broadcast() {
        return Some("broadcast");
    }
    // RFC 2544 benchmarking (198.18.0.0/15) and reserved (240.0.0.0/4)
    if (octets[0] == 198 && (octets[1] & 0b1111_1110) == 18) || octets[0] >= 240 {
        return (!policy.allow_private_ips).then_some("reserved");
    }
    None
}

fn classify_forbidden_ipv6(ip: Ipv6Addr, policy: &WasmHttpPolicy) -> Option<&'static str> {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return classify_forbidden_ipv4(mapped_v4, policy);
    }
    if ip.is_unspecified() {
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return (!policy.allow_loopback).then_some("loopback");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    let segs = ip.segments();
    // IPv4-compatible IPv6 (::a.b.c.d)
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return classify_forbidden_ipv4(v4, policy);
    }
    // RFC 6666 Discard-Only Address Block: 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return Some("discard");
    }
    // RFC 6052 NAT64 well-known prefix: 64:ff9b::/96 (check embedded IPv4 first)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        if let Some(kind) = classify_forbidden_ipv4(v4, policy) {
            return Some(kind);
        }
        return (!policy.allow_private_ips).then_some("nat64");
    }
    // RFC 8215 NAT64 local-use prefix: 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return (!policy.allow_private_ips).then_some("nat64");
    }
    // RFC 3056 6to4 prefix: 2002::/16 (check embedded IPv4 in segs[1..=2] first)
    if segs[0] == 0x2002 {
        let v4 = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        if let Some(kind) = classify_forbidden_ipv4(v4, policy) {
            return Some(kind);
        }
        return (!policy.allow_private_ips).then_some("6to4");
    }
    // RFC 4380 Teredo tunneling prefix: 2001::/32 (check obfuscated client IPv4 first)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let client_hi = !segs[6];
        let client_lo = !segs[7];
        let client_v4 = Ipv4Addr::new(
            (client_hi >> 8) as u8,
            client_hi as u8,
            (client_lo >> 8) as u8,
            client_lo as u8,
        );
        if let Some(kind) = classify_forbidden_ipv4(client_v4, policy) {
            return Some(kind);
        }
        return (!policy.allow_private_ips).then_some("teredo");
    }
    // RFC 4193 Unique Local Addresses: fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return (!policy.allow_private_ips).then_some("private");
    }
    // Link-local unicast: fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return (!policy.allow_private_ips).then_some("link-local");
    }
    // RFC 3879 Deprecated site-local unicast: fec0::/10
    if (segs[0] & 0xffc0) == 0xfec0 {
        return (!policy.allow_private_ips).then_some("site-local");
    }
    None
}

fn classify_forbidden_ip(ip: IpAddr, policy: &WasmHttpPolicy) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => classify_forbidden_ipv4(v4, policy),
        IpAddr::V6(v6) => classify_forbidden_ipv6(v6, policy),
    }
}

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed directly by [`cordis_http::Http`]
/// using [`WasmHttpPolicy::default()`] for SSRF protection and manifest host allowlists.
///
/// Enforces the calling plugin's `max_payload_bytes` limit while streaming the response body
/// so an oversized upstream response cannot exhaust host memory.
///
/// Supported methods:
/// - `"request"`: [`HttpRpcRequest`] -> [`HttpRpcResponse`]
#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service(http: Arc<cordis_http::Http>) -> WasmRpcService {
    http_client_rpc_service_with_policy(http, WasmHttpPolicy::default())
}

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed directly by [`cordis_http::Http`]
/// enforcing an explicit [`WasmHttpPolicy`] (SSRF IP/scheme checks, per-hop redirect
/// re-validation with [`cordis_http::RedirectMode::Manual`], and per-plugin manifest
/// `allowed_outbound_hosts`).
///
/// Supported methods:
/// - `"request"`: [`HttpRpcRequest`] -> [`HttpRpcResponse`]
#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service_with_policy(
    http: Arc<cordis_http::Http>,
    policy: WasmHttpPolicy,
) -> WasmRpcService {
    let policy = Arc::new(policy);
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "request",
        Arc::new(move |caller, payload| {
            let http = Arc::clone(&http);
            let policy = Arc::clone(&policy);
            let caller = caller.clone();
            let max_payload_bytes = caller.max_payload_bytes();
            Box::pin(async move {
                let req: HttpRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                if req.url.trim().is_empty() {
                    return Err("http request url must be non-empty".to_owned());
                }

                let mut current_url = req.url;
                let mut current_method = if req.method.trim().is_empty() {
                    "GET".to_owned()
                } else {
                    req.method.to_ascii_uppercase()
                };
                let mut current_headers = req.headers;
                let mut current_body = cordis_http::Bytes::from(req.body);
                let timeout_ms = req.timeout_ms;

                for hop in 0..=policy.max_redirects {
                    let (validated_url, pinned_addrs) = policy
                        .validate_and_resolve_url(&current_url, &caller)
                        .await?;

                    let mut cfg = cordis_http::RequestConfig::new();
                    cfg.method = Some(current_method.clone());
                    cfg.redirect = cordis_http::RedirectMode::Manual;
                    cfg.pinned_addrs = Some(pinned_addrs);
                    for (name, value) in &current_headers {
                        cfg.config.headers.push_append(name.clone(), value.clone());
                    }
                    if let Some(ms) = timeout_ms {
                        cfg.config.timeout = Some(ms);
                    }
                    if !current_body.is_empty() {
                        cfg.body = cordis_http::RequestBody::bytes(current_body.clone());
                    }

                    let response = http
                        .request(validated_url.as_str(), cfg)
                        .await
                        .map_err(|err| err.to_string())?;
                    let status = response.status;

                    let location = if matches!(status, 301 | 302 | 303 | 307 | 308) {
                        response
                            .headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                            .map(|(_, v)| v.to_owned())
                    } else {
                        None
                    };

                    if let Some(loc) = location {
                        response.body.cancel();
                        if hop >= policy.max_redirects {
                            return Err(format!(
                                "http redirect limit exceeded: max {} redirects allowed",
                                policy.max_redirects
                            ));
                        }
                        let next_url = validated_url
                            .join(&loc)
                            .map_err(|err| format!("invalid redirect location \"{loc}\": {err}"))?;
                        // Strip sensitive credentials if redirecting cross-origin.
                        if next_url.origin() != validated_url.origin() {
                            current_headers.retain(|(k, _)| {
                                !k.eq_ignore_ascii_case("authorization")
                                    && !k.eq_ignore_ascii_case("cookie")
                                    && !k.eq_ignore_ascii_case("proxy-authorization")
                            });
                        }
                        if status == 303
                            || ((status == 301 || status == 302) && current_method == "POST")
                        {
                            current_method = "GET".to_owned();
                            current_body = cordis_http::Bytes::new();
                        }
                        current_url = next_url.into();
                        continue;
                    }

                    let headers: Vec<(String, String)> = response
                        .headers
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();

                    let initial_capacity =
                        response_initial_capacity(&response.headers, max_payload_bytes);
                    let mut body = Vec::with_capacity(initial_capacity);
                    let mut stream = response.stream();
                    while let Some(chunk) = stream.next().await {
                        let bytes = chunk.map_err(|err| err.to_string())?;
                        if body.len().saturating_add(bytes.len()) > max_payload_bytes {
                            response.body.cancel();
                            return Err(format!(
                                "http response body exceeds max_payload_bytes ({max_payload_bytes})"
                            ));
                        }
                        body.extend_from_slice(&bytes);
                    }

                    let rpc_resp = HttpRpcResponse {
                        status,
                        headers,
                        body,
                    };
                    return encode_postcard(&rpc_resp).map_err(|err| err.to_string());
                }

                Err(format!(
                    "http redirect limit exceeded: max {} redirects allowed",
                    policy.max_redirects
                ))
            })
        }),
    );
    build_context_routed_service(SERVICE_HTTP, routes)
}

#[cfg(feature = "http-bridge")]
fn response_initial_capacity(
    headers: &cordis_http::HttpHeaders,
    max_payload_bytes: usize,
) -> usize {
    if headers.contains("content-encoding") {
        return 0;
    }
    let Some(raw) = headers.get("content-length") else {
        return 0;
    };
    let Some(cl) = raw.trim().parse::<u64>().ok() else {
        return 0;
    };
    usize::try_from(cl)
        .unwrap_or(max_payload_bytes)
        .min(max_payload_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::WasmResourceLimits;

    #[tokio::test]
    async fn wasm_http_policy_blocks_ssrf_ips_schemes_and_enforces_manifest_allowlist() {
        let policy = WasmHttpPolicy::default();
        let host_caller = WasmRpcCallerContext::host();

        // Blocked schemes
        for bad in [
            "file:///etc/passwd",
            "ftp://example.com/file",
            "gopher://127.0.0.1:70/",
            "javascript:alert(1)",
        ] {
            let err = policy.validate_url(bad, &host_caller).await.unwrap_err();
            assert!(err.contains("forbidden scheme"), "{bad} -> {err}");
        }

        // Blocked IP literals (loopback, private, link-local metadata, CGNAT, multicast, unspecified, IPv4-mapped IPv6)
        for bad_ip in [
            "http://127.0.0.1/admin",
            "http://[::1]/admin",
            "http://localhost/admin",
            "http://sub.localhost/admin",
            "http://10.0.0.1/internal",
            "http://172.16.0.1/internal",
            "http://192.168.1.1/router",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/cgnat",
            "http://224.0.0.1/mcast",
            "http://0.0.0.0/",
            "http://[::ffff:127.0.0.1]/mapped-loopback",
            "http://[::ffff:169.254.169.254]/mapped-meta",
            "http://[fc00::1]/ula",
            "http://[fe80::1]/link-local",
        ] {
            let err = policy.validate_url(bad_ip, &host_caller).await.unwrap_err();
            assert!(err.contains("ssrf protection denied"), "{bad_ip} -> {err}");
        }

        // Public IP literal allowed for host caller
        assert!(
            policy
                .validate_url("https://93.184.216.34/hello", &host_caller)
                .await
                .is_ok()
        );

        // Plugin manifest `allowed_outbound_hosts` enforcement
        let matcher = Arc::new(OutboundHostMatcher::compile(["93.184.216.34"]).unwrap());
        let plugin_caller = WasmRpcCallerContext::for_plugin(
            7,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("fetcher-plugin")
        .with_allowed_outbound_hosts(matcher);

        assert!(
            policy
                .validate_url("https://93.184.216.34/ok", &plugin_caller)
                .await
                .is_ok()
        );
        let denied = policy
            .validate_url("https://1.1.1.1/denied", &plugin_caller)
            .await
            .unwrap_err();
        assert!(denied.contains("capability denied"), "{denied}");
        assert!(denied.contains("fetcher-plugin"), "{denied}");
        assert!(denied.contains("allowed_outbound_hosts"), "{denied}");
    }

    #[cfg(feature = "http-bridge")]
    #[tokio::test]
    async fn http_client_rpc_service_revalidates_redirects_and_enforces_max_redirects() {
        use cordis_core::Context;
        use cordis_http::{
            ClientWebSocket, FetchInit, Http, HttpConfig, HttpError, HttpProxyScope, HttpResponse,
            HttpTransport, WebSocketInit,
        };
        use futures_util::future::BoxFuture;

        struct RedirectTestTransport;

        impl HttpTransport for RedirectTestTransport {
            fn fetch(
                &self,
                url: Url,
                _init: FetchInit,
                _proxy_scope: Option<HttpProxyScope>,
            ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
                Box::pin(async move {
                    let mut resp = HttpResponse::empty(302, "Found");
                    resp.url = url.to_string();
                    if url.path().ends_with("/to-meta") {
                        resp.headers
                            .set("location", "http://169.254.169.254/latest/meta-data/");
                    } else if url.path().ends_with("/loop") {
                        resp.headers.set("location", "http://93.184.216.34/loop");
                    } else {
                        resp = HttpResponse::new(200, "OK", "ok");
                        resp.url = url.to_string();
                    }
                    Ok(resp)
                })
            }

            fn websocket(
                &self,
                _url: Url,
                _init: WebSocketInit,
                _proxy_scope: Option<HttpProxyScope>,
            ) -> Result<ClientWebSocket, HttpError> {
                Err(HttpError::config_error("websocket unused in test"))
            }
        }

        let ctx = Context::new();
        let fs = Arc::new(cordis_fs::Fs::new());
        let http = Http::register_with(
            &ctx,
            HttpConfig::default(),
            fs,
            Arc::new(RedirectTestTransport),
        )
        .unwrap();

        let svc = http_client_rpc_service_with_policy(
            Arc::new(http),
            WasmHttpPolicy::default().with_max_redirects(2),
        );

        // Redirect to private/link-local IP must be blocked on hop 1.
        let meta_req = encode_postcard(&HttpRpcRequest {
            method: "GET".to_owned(),
            url: "http://93.184.216.34/to-meta".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout_ms: None,
        })
        .unwrap();
        let err = svc.call("request", meta_req).await.unwrap_err();
        assert!(err.contains("ssrf protection denied"), "{err}");

        // Infinite redirect loop must terminate at max_redirects (2).
        let loop_req = encode_postcard(&HttpRpcRequest {
            method: "GET".to_owned(),
            url: "http://93.184.216.34/loop".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout_ms: None,
        })
        .unwrap();
        let err = svc.call("request", loop_req).await.unwrap_err();
        assert!(err.contains("redirect limit exceeded"), "{err}");
    }

    #[tokio::test]
    async fn wasm_http_policy_blocks_ipv6_transition_and_special_ranges() {
        let default_policy = WasmHttpPolicy::default();
        let host_caller = WasmRpcCallerContext::host();

        for bad_v6 in [
            "http://[64:ff9b::127.0.0.1]/",
            "http://[64:ff9b::93.184.216.34]/",
            "http://[64:ff9b:1::1]/",
            "http://[2002:7f00:0001::]/",
            "http://[2002:5db8:d822::]/",
            "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            "http://[fec0::1]/",
            "http://[100::1]/",
        ] {
            let err = default_policy
                .validate_url(bad_v6, &host_caller)
                .await
                .unwrap_err();
            assert!(
                err.contains("ssrf protection denied"),
                "{bad_v6} should be denied, got: {err}"
            );
        }

        // Embedded loopback in NAT64 / 6to4 must remain blocked even when private IPs are allowed.
        let allow_private = WasmHttpPolicy::default().with_allow_private_ips(true);
        for embedded_loopback in ["http://[64:ff9b::127.0.0.1]/", "http://[2002:7f00:0001::]/"] {
            let err = allow_private
                .validate_url(embedded_loopback, &host_caller)
                .await
                .unwrap_err();
            assert!(err.contains("loopback"), "{embedded_loopback} -> {err}");
        }

        // Discard-only 100::/64 is always blocked even when private & loopback are allowed.
        let permissive = WasmHttpPolicy::default()
            .with_allow_private_ips(true)
            .with_allow_loopback(true);
        let err = permissive
            .validate_url("http://[100::1]/", &host_caller)
            .await
            .unwrap_err();
        assert!(err.contains("discard"), "100::1 -> {err}");
    }

    #[tokio::test]
    async fn dns_cache_hit_expiry_eviction_cap_and_forbidden_ip_not_cached() {
        let cache = DnsCache::new(Duration::from_millis(50), 2);
        let base = Instant::now();
        let a1: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let a2: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let a3: SocketAddr = "8.8.8.8:443".parse().unwrap();

        // Insert & hit before expiry.
        cache.insert("one.example".to_owned(), 443, &[a1], base);
        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.get("one.example", 443, base + Duration::from_millis(10)),
            Some(vec![a1])
        );

        // Eviction cap: inserting 2 more distinct keys evicts oldest ("one.example").
        cache.insert(
            "two.example".to_owned(),
            443,
            &[a2],
            base + Duration::from_millis(15),
        );
        cache.insert(
            "three.example".to_owned(),
            443,
            &[a3],
            base + Duration::from_millis(20),
        );
        assert_eq!(cache.len(), 2);
        assert_eq!(
            cache.get("one.example", 443, base + Duration::from_millis(25)),
            None
        );
        assert_eq!(
            cache.get("two.example", 443, base + Duration::from_millis(25)),
            Some(vec![a2])
        );
        assert_eq!(
            cache.get("three.example", 443, base + Duration::from_millis(25)),
            Some(vec![a3])
        );

        // Expiry removes stale entries.
        assert_eq!(
            cache.get("two.example", 443, base + Duration::from_millis(100)),
            None
        );
        assert_eq!(
            cache.get("three.example", 443, base + Duration::from_millis(100)),
            None
        );
        assert_eq!(cache.len(), 0);

        // Disabled cache (zero TTL or zero cap) stores nothing.
        let zero_ttl = DnsCache::new(Duration::ZERO, 16);
        zero_ttl.insert("disabled.example".to_owned(), 80, &[a1], base);
        assert_eq!(zero_ttl.len(), 0);

        let zero_cap = DnsCache::new(Duration::from_secs(30), 0);
        zero_cap.insert("disabled.example".to_owned(), 80, &[a1], base);
        assert_eq!(zero_cap.len(), 0);

        // Forbidden loopback domain must be rejected and never cached.
        let strict_policy = WasmHttpPolicy::default();
        let host_caller = WasmRpcCallerContext::host();
        assert!(
            strict_policy
                .validate_and_resolve_url("http://localhost:80/", &host_caller)
                .await
                .is_err()
        );
        assert_eq!(strict_policy.dns_cache.len(), 0);

        // Allowed loopback domain resolves, returns pinned SocketAddrs, and populates cache.
        let loopback_policy = WasmHttpPolicy::default()
            .with_allow_loopback(true)
            .with_dns_cache_ttl(Duration::from_secs(10))
            .with_dns_cache_max_entries(8);
        let (url, addrs) = loopback_policy
            .validate_and_resolve_url("http://localhost:8080/ping", &host_caller)
            .await
            .expect("localhost should resolve when allow_loopback is true");
        assert_eq!(url.as_str(), "http://localhost:8080/ping");
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|a| a.port() == 8080));
        assert_eq!(loopback_policy.dns_cache.len(), 1);
    }

    #[cfg(feature = "http-bridge")]
    #[tokio::test]
    async fn http_client_rpc_service_strips_proxy_authorization_pins_hops_and_shares_body() {
        use cordis_core::Context;
        use cordis_http::{
            ClientWebSocket, FetchInit, Http, HttpConfig, HttpError, HttpHeaders, HttpProxyScope,
            HttpResponse, HttpTransport, WebSocketInit,
        };
        use futures_util::future::BoxFuture;

        #[derive(Debug, Clone)]
        struct RecordedHop {
            url: String,
            method: String,
            headers: Vec<(String, String)>,
            pinned_addrs: Option<Vec<SocketAddr>>,
            body_len: usize,
        }

        struct RecordingTransport {
            hops: Arc<Mutex<Vec<RecordedHop>>>,
        }

        impl HttpTransport for RecordingTransport {
            fn fetch(
                &self,
                url: Url,
                init: FetchInit,
                _proxy_scope: Option<HttpProxyScope>,
            ) -> BoxFuture<'static, Result<HttpResponse, HttpError>> {
                let hops = Arc::clone(&self.hops);
                Box::pin(async move {
                    let body_len = match &init.body {
                        cordis_http::RequestBody::Bytes { data, .. } => data.len(),
                        cordis_http::RequestBody::Empty => 0,
                        _ => 0,
                    };
                    let headers: Vec<(String, String)> = init
                        .headers
                        .iter()
                        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
                        .collect();
                    hops.lock().unwrap().push(RecordedHop {
                        url: url.to_string(),
                        method: init.method.clone(),
                        headers,
                        pinned_addrs: init.pinned_addrs.clone(),
                        body_len,
                    });

                    if url.path() == "/cross-origin-307" {
                        let mut resp = HttpResponse::empty(307, "Temporary Redirect");
                        resp.headers
                            .set("location", "http://1.1.1.1:8080/final-target");
                        return Ok(resp);
                    }
                    if url.path() == "/same-origin-302" {
                        let mut resp = HttpResponse::empty(302, "Found");
                        resp.headers.set("location", "/same-origin-final");
                        return Ok(resp);
                    }

                    let mut resp = HttpResponse::new(200, "OK", "done");
                    resp.headers.set("content-length", "4");
                    Ok(resp)
                })
            }

            fn websocket(
                &self,
                _url: Url,
                _init: WebSocketInit,
                _proxy_scope: Option<HttpProxyScope>,
            ) -> Result<ClientWebSocket, HttpError> {
                Err(HttpError::config_error("websocket unused in test"))
            }
        }

        let hops = Arc::new(Mutex::new(Vec::new()));
        let ctx = Context::new();
        let fs = Arc::new(cordis_fs::Fs::new());
        let http = Http::register_with(
            &ctx,
            HttpConfig::default(),
            fs,
            Arc::new(RecordingTransport {
                hops: Arc::clone(&hops),
            }),
        )
        .unwrap();

        let svc = http_client_rpc_service_with_policy(
            Arc::new(http),
            WasmHttpPolicy::default().with_max_redirects(3),
        );

        // 1) Cross-origin 307 redirect: must pin both hops, preserve body via Bytes, and strip
        //    authorization, cookie, AND proxy-authorization on hop 1.
        let payload = vec![b'A'; 1024];
        let cross_req = encode_postcard(&HttpRpcRequest {
            method: "POST".to_owned(),
            url: "http://93.184.216.34/cross-origin-307".to_owned(),
            headers: vec![
                ("Authorization".to_owned(), "Bearer secret".to_owned()),
                ("Cookie".to_owned(), "sid=abc".to_owned()),
                (
                    "Proxy-Authorization".to_owned(),
                    "Basic cHJveHk6c2VjcmV0".to_owned(),
                ),
                ("X-Custom".to_owned(), "keep-me".to_owned()),
            ],
            body: payload,
            timeout_ms: None,
        })
        .unwrap();
        let resp_bytes = svc.call("request", cross_req).await.unwrap();
        let resp: HttpRpcResponse = decode_postcard(&resp_bytes).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"done");

        let recorded = hops.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].url, "http://93.184.216.34/cross-origin-307");
        assert_eq!(recorded[1].url, "http://1.1.1.1:8080/final-target");
        assert_eq!(
            recorded[0].pinned_addrs,
            Some(vec!["93.184.216.34:80".parse().unwrap()])
        );
        assert_eq!(
            recorded[1].pinned_addrs,
            Some(vec!["1.1.1.1:8080".parse().unwrap()])
        );
        assert_eq!(recorded[0].body_len, 1024);
        assert_eq!(recorded[1].body_len, 1024);
        assert_eq!(recorded[1].method, "POST");
        assert!(
            !recorded[1]
                .headers
                .iter()
                .any(|(k, _)| k == "authorization" || k == "cookie" || k == "proxy-authorization"),
            "cross-origin redirect must strip authorization, cookie, and proxy-authorization: {:?}",
            recorded[1].headers
        );
        assert!(
            recorded[1]
                .headers
                .iter()
                .any(|(k, v)| k == "x-custom" && v == "keep-me")
        );

        // 2) Same-origin 302 POST->GET redirect: preserves credentials and clears body.
        hops.lock().unwrap().clear();
        let same_req = encode_postcard(&HttpRpcRequest {
            method: "POST".to_owned(),
            url: "http://93.184.216.34/same-origin-302".to_owned(),
            headers: vec![
                ("Authorization".to_owned(), "Bearer same".to_owned()),
                ("Proxy-Authorization".to_owned(), "Basic same".to_owned()),
            ],
            body: b"post-body".to_vec(),
            timeout_ms: None,
        })
        .unwrap();
        svc.call("request", same_req).await.unwrap();
        let same_hops = hops.lock().unwrap().clone();
        assert_eq!(same_hops.len(), 2);
        assert_eq!(same_hops[1].method, "GET");
        assert_eq!(same_hops[1].body_len, 0);
        assert!(
            same_hops[1]
                .headers
                .iter()
                .any(|(k, _)| k == "authorization")
        );

        // 3) Response capacity preallocation helper checks.
        let mut h = HttpHeaders::new();
        assert_eq!(response_initial_capacity(&h, 65_536), 0);
        h.set("content-length", "4096");
        assert_eq!(response_initial_capacity(&h, 65_536), 4096);
        h.set("content-length", "999999999");
        assert_eq!(response_initial_capacity(&h, 65_536), 65_536);
        h.set("content-length", "4096");
        h.set("content-encoding", "gzip");
        assert_eq!(response_initial_capacity(&h, 65_536), 0);
    }
}
