use super::dns_cache::{DEFAULT_DNS_CACHE_MAX_ENTRIES, DEFAULT_DNS_CACHE_TTL, DnsCache};
use crate::host::{
    OutboundHostMatcher, WasmRpcCallerContext, format_capability_denial_with_source,
};
use std::borrow::Cow;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::{Host, Url};

/// Default maximum HTTP redirect hops permitted by [`WasmHttpPolicy`].
pub const DEFAULT_MAX_HTTP_REDIRECTS: usize = 5;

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
    pub(super) dns_cache: Arc<DnsCache>,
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
            dns_cache: Arc::new(DnsCache::new()),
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
        self.dns_cache = Arc::new(DnsCache::new());
        self
    }

    /// Sets the maximum number of `(host, port)` entries in the bounded DNS cache (`0` disables caching).
    pub fn with_dns_cache_max_entries(mut self, max_entries: usize) -> Self {
        self.dns_cache_max_entries = max_entries;
        self.dns_cache = Arc::new(DnsCache::new());
        self
    }

    #[doc(hidden)]
    pub fn dns_cache(&self) -> &Arc<DnsCache> {
        &self.dns_cache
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
        self.validate_and_resolve_url_shared(raw_url, caller)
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
            return Err(format_capability_denial_with_source(
                caller.plugin_name(),
                "outbound host",
                target,
                "allowed_outbound_hosts",
                caller.capability_source(),
            ));
        }
        caller.check_outbound_host(&parsed)?;

        let port = parsed.port_or_known_default().unwrap_or(80);
        let validated_addrs: Arc<[SocketAddr]> = match host {
            Host::Ipv4(ipv4) => {
                let ip = IpAddr::V4(ipv4);
                self.check_ip(ip)?;
                Arc::from([SocketAddr::new(ip, port)])
            }
            Host::Ipv6(ipv6) => {
                let ip = IpAddr::V6(ipv6);
                self.check_ip(ip)?;
                Arc::from([SocketAddr::new(ip, port)])
            }
            Host::Domain(domain) => {
                let normalized_domain = normalize_domain_host(domain);
                if !self.allow_loopback && is_localhost_domain(normalized_domain.as_ref()) {
                    return Err(format!(
                        "ssrf protection denied outbound request to loopback host \"{domain}\""
                    ));
                }
                let now = Instant::now();
                if let Some(cached) = self.dns_cache.get(
                    normalized_domain.as_ref(),
                    port,
                    now,
                    self.dns_cache_ttl,
                    self.dns_cache_max_entries,
                ) {
                    for addr in cached.iter() {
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
                        self.dns_cache_ttl,
                        self.dns_cache_max_entries,
                    );
                    Arc::from(resolved)
                }
            }
        };

        Ok((parsed, validated_addrs))
    }
}

pub(super) fn normalize_domain_host(domain: &str) -> Cow<'_, str> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

pub(super) fn is_localhost_domain(normalized_lower_domain: &str) -> bool {
    normalized_lower_domain == "localhost" || normalized_lower_domain.ends_with(".localhost")
}

pub(super) fn classify_forbidden_ipv4(
    ip: Ipv4Addr,
    policy: &WasmHttpPolicy,
) -> Option<&'static str> {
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

pub(super) fn classify_forbidden_ipv6(
    ip: Ipv6Addr,
    policy: &WasmHttpPolicy,
) -> Option<&'static str> {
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

pub(super) fn classify_forbidden_ip(ip: IpAddr, policy: &WasmHttpPolicy) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => classify_forbidden_ipv4(v4, policy),
        IpAddr::V6(v6) => classify_forbidden_ipv6(v6, policy),
    }
}
