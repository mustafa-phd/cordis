#[cfg(feature = "http-bridge")]
use super::{async_ctx_route, build_context_routed_service};
use super::{async_route, build_routed_service};
use crate::abi::{HttpRpcRequest, HttpRpcResponse, SERVICE_HTTP};
use crate::host::{
    OutboundHostMatcher, WasmRpcCallerContext, WasmRpcService, format_capability_denial_with_source,
};
use cordis_core::lock::{read, write};
#[cfg(feature = "http-bridge")]
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use std::borrow::{Borrow, Cow};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use url::{Host, Url};

/// Default TTL for cached validated DNS lookups in [`WasmHttpPolicy`] (30 seconds).
pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(30);
/// Default maximum number of `(host, port)` entries stored in [`WasmHttpPolicy`]'s DNS cache.
pub const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 256;
/// Default maximum HTTP redirect hops permitted by [`WasmHttpPolicy`].
pub const DEFAULT_MAX_HTTP_REDIRECTS: usize = 5;

// ---------------------------------------------------------------------------
// O(1) Bounded LRU DNS Cache
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    host: String,
    port: u16,
}

impl Hash for CacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host.as_str().hash(state);
        self.port.hash(state);
    }
}

trait CacheKeyRef {
    fn host(&self) -> &str;
    fn port(&self) -> u16;
}
impl CacheKeyRef for CacheKey {
    fn host(&self) -> &str {
        &self.host
    }
    fn port(&self) -> u16 {
        self.port
    }
}
impl CacheKeyRef for (&str, u16) {
    fn host(&self) -> &str {
        self.0
    }
    fn port(&self) -> u16 {
        self.1
    }
}
impl<'a> Borrow<dyn CacheKeyRef + 'a> for CacheKey {
    fn borrow(&self) -> &(dyn CacheKeyRef + 'a) {
        self
    }
}
impl PartialEq for dyn CacheKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.port() == other.port() && self.host() == other.host()
    }
}
impl Eq for dyn CacheKeyRef + '_ {}
impl Hash for dyn CacheKeyRef + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host().hash(state);
        self.port().hash(state);
    }
}

#[derive(Debug)]
struct DnsCacheNode {
    key: CacheKey,
    addrs: Arc<[SocketAddr]>,
    inserted_at: Instant,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Default)]
struct DnsCacheInner {
    index: HashMap<CacheKey, usize>,
    nodes: Vec<Option<DnsCacheNode>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl DnsCacheInner {
    fn clear(&mut self) {
        self.index.clear();
        self.nodes.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let n = self.nodes[idx].as_ref().expect("valid LRU node");
            (n.prev, n.next)
        };
        if let Some(p) = prev {
            self.nodes[p].as_mut().expect("valid prev").next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].as_mut().expect("valid next").prev = prev;
        } else {
            self.tail = prev;
        }
        let n = self.nodes[idx].as_mut().expect("valid LRU node");
        n.prev = None;
        n.next = None;
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let n = self.nodes[idx].as_mut().expect("valid LRU node");
            n.prev = None;
            n.next = old_head;
        }
        if let Some(h) = old_head {
            self.nodes[h].as_mut().expect("valid head").prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn remove_idx(&mut self, idx: usize) {
        self.detach(idx);
        if let Some(node) = self.nodes[idx].take() {
            self.index.remove(&node.key);
            if self.index.is_empty() {
                self.nodes.clear();
                self.free.clear();
            } else {
                self.free.push(idx);
            }
        }
    }

    fn evict_to_cap(&mut self, max_entries: usize) {
        while self.index.len() > max_entries {
            let Some(lru) = self.tail else { break };
            self.remove_idx(lru);
        }
    }
}

#[derive(Debug, Default)]
#[doc(hidden)]
pub struct DnsCache {
    inner: RwLock<DnsCacheInner>,
}

impl DnsCache {
    #[doc(hidden)]
    pub fn new() -> Self {
        Self::default()
    }

    fn clear_if_nonempty(&self) {
        let needs_clear = {
            let inner = read(&self.inner);
            !inner.index.is_empty() || !inner.nodes.is_empty()
        };
        if needs_clear {
            let mut inner = write(&self.inner);
            if !inner.index.is_empty() || !inner.nodes.is_empty() {
                inner.clear();
            }
        }
    }

    #[doc(hidden)]
    pub fn get(
        &self,
        host: &str,
        port: u16,
        now: Instant,
        ttl: Duration,
        max_entries: usize,
    ) -> Option<Arc<[SocketAddr]>> {
        if max_entries == 0 || ttl.is_zero() {
            self.clear_if_nonempty();
            return None;
        }
        let lookup: (&str, u16) = (host, port);
        let lookup_ref: &dyn CacheKeyRef = &lookup;

        enum Outcome {
            Hit(Arc<[SocketAddr]>),
            Miss,
            NeedsWrite,
        }
        let outcome = {
            let inner = read(&self.inner);
            if inner.index.len() > max_entries {
                Outcome::NeedsWrite
            } else if let Some(&idx) = inner.index.get(lookup_ref) {
                let node = inner.nodes[idx].as_ref().expect("valid LRU node");
                if now.saturating_duration_since(node.inserted_at) >= ttl {
                    Outcome::NeedsWrite
                } else {
                    Outcome::Hit(Arc::clone(&node.addrs))
                }
            } else {
                Outcome::Miss
            }
        };
        match outcome {
            Outcome::Hit(addrs) => Some(addrs),
            Outcome::Miss => None,
            Outcome::NeedsWrite => {
                let mut inner = write(&self.inner);
                inner.evict_to_cap(max_entries);
                let &idx = inner.index.get(lookup_ref)?;
                let expired =
                    now.saturating_duration_since(inner.nodes[idx].as_ref()?.inserted_at) >= ttl;
                if expired {
                    inner.remove_idx(idx);
                    return None;
                }
                inner.nodes[idx].as_ref().map(|n| Arc::clone(&n.addrs))
            }
        }
    }

    #[doc(hidden)]
    pub fn insert(
        &self,
        host: String,
        port: u16,
        addrs: &[SocketAddr],
        now: Instant,
        ttl: Duration,
        max_entries: usize,
    ) {
        if max_entries == 0 || ttl.is_zero() {
            self.clear_if_nonempty();
            return;
        }
        if addrs.is_empty() {
            return;
        }
        let mut inner = write(&self.inner);
        let key = CacheKey { host, port };
        if let Some(&idx) = inner.index.get(&key) {
            if let Some(node) = inner.nodes[idx].as_mut() {
                node.addrs = Arc::from(addrs);
                node.inserted_at = now;
            }
            if inner.head != Some(idx) {
                inner.detach(idx);
                inner.push_front(idx);
            }
            inner.evict_to_cap(max_entries);
            return;
        }
        inner.evict_to_cap(max_entries.saturating_sub(1));
        let node = DnsCacheNode {
            key: key.clone(),
            addrs: Arc::from(addrs),
            inserted_at: now,
            prev: None,
            next: None,
        };
        let idx = if let Some(slot) = inner.free.pop() {
            inner.nodes[slot] = Some(node);
            slot
        } else {
            let slot = inner.nodes.len();
            inner.nodes.push(Some(node));
            slot
        };
        inner.index.insert(key, idx);
        inner.push_front(idx);
    }

    #[doc(hidden)]
    pub fn len(&self) -> usize {
        read(&self.inner).index.len()
    }
    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[doc(hidden)]
    pub fn node_slots_len(&self) -> usize {
        read(&self.inner).nodes.len()
    }
    #[doc(hidden)]
    pub fn free_slots_len(&self) -> usize {
        read(&self.inner).free.len()
    }
}

// ---------------------------------------------------------------------------
// Outbound HTTP SSRF Policy
// ---------------------------------------------------------------------------

/// Outbound HTTP SSRF protection and host allowlist policy.
#[derive(Debug, Clone)]
pub struct WasmHttpPolicy {
    pub allow_private_ips: bool,
    pub allow_loopback: bool,
    pub allowed_schemes: HashSet<String>,
    pub max_redirects: usize,
    pub allowed_hosts: Option<OutboundHostMatcher>,
    pub dns_cache_ttl: Duration,
    pub dns_cache_max_entries: usize,
    dns_cache: Arc<DnsCache>,
}

impl Default for WasmHttpPolicy {
    fn default() -> Self {
        Self {
            allow_private_ips: false,
            allow_loopback: false,
            allowed_schemes: HashSet::from(["http".to_owned(), "https".to_owned()]),
            max_redirects: DEFAULT_MAX_HTTP_REDIRECTS,
            allowed_hosts: None,
            dns_cache_ttl: DEFAULT_DNS_CACHE_TTL,
            dns_cache_max_entries: DEFAULT_DNS_CACHE_MAX_ENTRIES,
            dns_cache: Arc::new(DnsCache::new()),
        }
    }
}

impl WasmHttpPolicy {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_allow_private_ips(mut self, allow: bool) -> Self {
        self.allow_private_ips = allow;
        self
    }
    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }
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
    pub fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }
    pub fn with_allowed_hosts(mut self, matcher: OutboundHostMatcher) -> Self {
        self.allowed_hosts = Some(matcher);
        self
    }
    pub fn with_dns_cache_ttl(mut self, ttl: Duration) -> Self {
        self.dns_cache_ttl = ttl;
        self.dns_cache = Arc::new(DnsCache::new());
        self
    }
    pub fn with_dns_cache_max_entries(mut self, max_entries: usize) -> Self {
        self.dns_cache_max_entries = max_entries;
        self.dns_cache = Arc::new(DnsCache::new());
        self
    }
    #[doc(hidden)]
    pub fn dns_cache(&self) -> &Arc<DnsCache> {
        &self.dns_cache
    }

    pub fn check_ip(&self, ip: IpAddr) -> Result<(), String> {
        let kind = match ip {
            IpAddr::V4(v4) => classify_forbidden_ipv4(v4, self),
            IpAddr::V6(v6) => classify_forbidden_ipv6(v6, self),
        };
        if let Some(kind) = kind {
            return Err(format!(
                "ssrf protection denied outbound request to {kind} IP address {ip}"
            ));
        }
        Ok(())
    }

    pub async fn validate_url(
        &self,
        raw_url: &str,
        caller: &WasmRpcCallerContext,
    ) -> Result<Url, String> {
        self.validate_and_resolve_url_shared(raw_url, caller)
            .await
            .map(|(url, _)| url)
    }

    pub async fn validate_and_resolve_url(
        &self,
        raw_url: &str,
        caller: &WasmRpcCallerContext,
    ) -> Result<(Url, Vec<SocketAddr>), String> {
        let (url, addrs) = self
            .validate_and_resolve_url_shared(raw_url, caller)
            .await?;
        Ok((url, addrs.to_vec()))
    }

    async fn validate_and_resolve_url_shared(
        &self,
        raw_url: &str,
        caller: &WasmRpcCallerContext,
    ) -> Result<(Url, Arc<[SocketAddr]>), String> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err("http request url must be non-empty".to_owned());
        }
        let parsed = Url::parse(trimmed)
            .map_err(|e| format!("invalid outbound http url \"{trimmed}\": {e}"))?;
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
            return Err(format_capability_denial_with_source(
                caller.plugin_name(),
                "outbound host",
                parsed.host_str().unwrap_or(trimmed),
                "allowed_outbound_hosts",
                caller.capability_source(),
            ));
        }
        caller.check_outbound_host(&parsed)?;

        let port = parsed.port_or_known_default().unwrap_or(80);
        let validated: Arc<[SocketAddr]> = match host {
            Host::Ipv4(v4) => {
                let ip = IpAddr::V4(v4);
                self.check_ip(ip)?;
                Arc::from([SocketAddr::new(ip, port)])
            }
            Host::Ipv6(v6) => {
                let ip = IpAddr::V6(v6);
                self.check_ip(ip)?;
                Arc::from([SocketAddr::new(ip, port)])
            }
            Host::Domain(domain) => {
                let norm = normalize_domain_host(domain);
                if !self.allow_loopback && (norm == "localhost" || norm.ends_with(".localhost")) {
                    return Err(format!(
                        "ssrf protection denied outbound request to loopback host \"{domain}\""
                    ));
                }
                if let Some(cached) = self.dns_cache.get(
                    norm.as_ref(),
                    port,
                    Instant::now(),
                    self.dns_cache_ttl,
                    self.dns_cache_max_entries,
                ) {
                    for addr in cached.iter() {
                        self.check_ip(addr.ip())?;
                    }
                    cached
                } else {
                    let addrs = tokio::net::lookup_host((domain, port)).await.map_err(|e| {
                        format!("failed to resolve outbound host \"{domain}\": {e}")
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
                        norm.into_owned(),
                        port,
                        &resolved,
                        Instant::now(),
                        self.dns_cache_ttl,
                        self.dns_cache_max_entries,
                    );
                    Arc::from(resolved)
                }
            }
        };
        Ok((parsed, validated))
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

#[inline]
fn ipv4_from_u16_pair(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

fn classify_forbidden_ipv4(ip: Ipv4Addr, policy: &WasmHttpPolicy) -> Option<&'static str> {
    let o = ip.octets();
    if ip.is_unspecified() || o[0] == 0 {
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
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return (!policy.allow_private_ips).then_some("cgnat");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    if ip.is_broadcast() {
        return Some("broadcast");
    }
    if (o[0] == 198 && (o[1] & 0b1111_1110) == 18) || o[0] >= 240 {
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
    let s = ip.segments();
    if s[0..6] == [0; 6] {
        return classify_forbidden_ipv4(ipv4_from_u16_pair(s[6], s[7]), policy);
    }
    if s[0] == 0x0100 && s[1..4] == [0; 3] {
        return Some("discard");
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        return classify_forbidden_ipv4(ipv4_from_u16_pair(s[6], s[7]), policy)
            .or_else(|| (!policy.allow_private_ips).then_some("nat64"));
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return (!policy.allow_private_ips).then_some("nat64");
    }
    if s[0] == 0x2002 {
        return classify_forbidden_ipv4(ipv4_from_u16_pair(s[1], s[2]), policy)
            .or_else(|| (!policy.allow_private_ips).then_some("6to4"));
    }
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return classify_forbidden_ipv4(ipv4_from_u16_pair(!s[6], !s[7]), policy)
            .or_else(|| (!policy.allow_private_ips).then_some("teredo"));
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return (!policy.allow_private_ips).then_some("private");
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return (!policy.allow_private_ips).then_some("link-local");
    }
    if (s[0] & 0xffc0) == 0xfec0 {
        return (!policy.allow_private_ips).then_some("site-local");
    }
    None
}

// ---------------------------------------------------------------------------
// Outbound HTTP RPC Bridges
// ---------------------------------------------------------------------------

/// Async handler callback invoked by [`http_rpc_service`] for outbound HTTP requests.
pub type HttpRpcExecutor = Arc<
    dyn Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed by an async HTTP executor.
pub fn http_rpc_service<F>(executor: F) -> WasmRpcService
where
    F: Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
{
    let executor: HttpRpcExecutor = Arc::new(executor);
    let e1 = Arc::clone(&executor);
    let routes = HashMap::from([(
        "request",
        async_route(move |req: HttpRpcRequest| {
            let e = Arc::clone(&e1);
            async move { e(req).await }
        }),
    )]);
    build_routed_service(SERVICE_HTTP, routes).with_typed_http(move |_caller, req| executor(req))
}

#[cfg(feature = "http-bridge")]
fn execute_http_client_request(
    http: Arc<cordis_http::Http>,
    policy: Arc<WasmHttpPolicy>,
    caller: Arc<WasmRpcCallerContext>,
    req: HttpRpcRequest,
) -> BoxFuture<'static, Result<HttpRpcResponse, String>> {
    let max_payload_bytes = caller.max_payload_bytes();
    Box::pin(async move {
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
            cfg.block_private_ips = !policy.allow_private_ips;
            cfg.allow_loopback = policy.allow_loopback;
            for (name, value) in &current_headers {
                if !is_forbidden_plugin_request_header(name) {
                    cfg.config.headers.push_append(name.clone(), value.clone());
                }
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
                .map_err(|e| e.to_string())?;
            let status = response.status;
            let location = matches!(status, 301 | 302 | 303 | 307 | 308)
                .then(|| {
                    response
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .map(|(_, v)| v.to_owned())
                })
                .flatten();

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
                    .map_err(|e| format!("invalid redirect location \"{loc}\": {e}"))?;
                if next_url.origin() != validated_url.origin() {
                    current_headers.retain(|(k, _)| {
                        !matches!(
                            k.to_ascii_lowercase().as_str(),
                            "authorization" | "cookie" | "proxy-authorization" | "host"
                        )
                    });
                }
                if status == 303 || ((status == 301 || status == 302) && current_method == "POST") {
                    if current_method != "HEAD" {
                        current_method = "GET".to_owned();
                    }
                    current_body = cordis_http::Bytes::new();
                    current_headers.retain(|(k, _)| {
                        !matches!(
                            k.to_ascii_lowercase().as_str(),
                            "content-length" | "content-type" | "transfer-encoding"
                        )
                    });
                }
                current_url = next_url.into();
                continue;
            }

            let headers = response
                .headers
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            let mut body = Vec::with_capacity(response_initial_capacity(
                &response.headers,
                max_payload_bytes,
            ));
            let mut stream = response.stream();
            while let Some(chunk) = stream.next().await {
                let bytes = chunk.map_err(|e| e.to_string())?;
                if body.len().saturating_add(bytes.len()) > max_payload_bytes {
                    response.body.cancel();
                    return Err(format!(
                        "http response body exceeds max_payload_bytes ({max_payload_bytes})"
                    ));
                }
                body.extend_from_slice(&bytes);
            }
            return Ok(HttpRpcResponse {
                status,
                headers,
                body,
            });
        }
        Err(format!(
            "http redirect limit exceeded: max {} redirects allowed",
            policy.max_redirects
        ))
    })
}

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed by [`cordis_http::Http`].
#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service(http: Arc<cordis_http::Http>) -> WasmRpcService {
    http_client_rpc_service_with_policy(http, WasmHttpPolicy::default())
}

/// Creates a pre-wired `http` [`WasmRpcService`] bridge enforcing an explicit [`WasmHttpPolicy`].
#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service_with_policy(
    http: Arc<cordis_http::Http>,
    policy: WasmHttpPolicy,
) -> WasmRpcService {
    let policy = Arc::new(policy);
    let (h1, p1) = (Arc::clone(&http), Arc::clone(&policy));
    let routes = HashMap::from([(
        "request",
        async_ctx_route(move |caller, req: HttpRpcRequest| {
            execute_http_client_request(Arc::clone(&h1), Arc::clone(&p1), caller, req)
        }),
    )]);
    build_context_routed_service(SERVICE_HTTP, routes).with_typed_http(move |caller, req| {
        execute_http_client_request(Arc::clone(&http), Arc::clone(&policy), caller, req)
    })
}

#[cfg(feature = "http-bridge")]
#[inline]
fn is_forbidden_plugin_request_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "content-length"
            | "transfer-encoding"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "upgrade"
            | "host"
    )
}

#[cfg(feature = "http-bridge")]
#[doc(hidden)]
pub fn response_initial_capacity(
    headers: &cordis_http::HttpHeaders,
    max_payload_bytes: usize,
) -> usize {
    if headers.contains("content-encoding") {
        return 0;
    }
    headers
        .get("content-length")
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map_or(0, |cl| {
            usize::try_from(cl)
                .unwrap_or(max_payload_bytes)
                .min(max_payload_bytes)
        })
}
