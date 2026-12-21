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
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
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

/// Outbound HTTP SSRF protection and host allowlist policy enforced by
/// [`http_client_rpc_service`] and [`http_client_rpc_service_with_policy`].
///
/// By default:
/// - Only `http` and `https` schemes are permitted.
/// - Loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC 1918 private networks, link-local
///   (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, unspecified,
///   and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) addresses are rejected.
/// - Redirects are handled manually and re-validated on every hop up to `max_redirects` (5).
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

        match host {
            Host::Ipv4(ipv4) => {
                self.check_ip(IpAddr::V4(ipv4))?;
            }
            Host::Ipv6(ipv6) => {
                self.check_ip(IpAddr::V6(ipv6))?;
            }
            Host::Domain(domain) => {
                let lower = domain.to_ascii_lowercase();
                if !self.allow_loopback && (lower == "localhost" || lower.ends_with(".localhost")) {
                    return Err(format!(
                        "ssrf protection denied outbound request to loopback host \"{domain}\""
                    ));
                }
                let port = parsed.port_or_known_default().unwrap_or(80);
                let addrs = tokio::net::lookup_host((domain, port))
                    .await
                    .map_err(|err| {
                        format!("failed to resolve outbound host \"{domain}\": {err}")
                    })?;
                let mut resolved_any = false;
                for addr in addrs {
                    resolved_any = true;
                    self.check_ip(addr.ip())?;
                }
                if !resolved_any {
                    return Err(format!(
                        "failed to resolve outbound host \"{domain}\": no addresses returned"
                    ));
                }
            }
        }

        Ok(parsed)
    }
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
    // RFC 4193 Unique Local Addresses: fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return (!policy.allow_private_ips).then_some("private");
    }
    // Link-local unicast: fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return (!policy.allow_private_ips).then_some("link-local");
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
                let mut current_body = req.body;
                let timeout_ms = req.timeout_ms;

                for hop in 0..=policy.max_redirects {
                    let validated_url = policy.validate_url(&current_url, &caller).await?;

                    let mut cfg = cordis_http::RequestConfig::new();
                    cfg.method = Some(current_method.clone());
                    cfg.redirect = cordis_http::RedirectMode::Manual;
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
                            });
                        }
                        if status == 303
                            || ((status == 301 || status == 302) && current_method == "POST")
                        {
                            current_method = "GET".to_owned();
                            current_body.clear();
                        }
                        current_url = next_url.into();
                        continue;
                    }

                    let headers: Vec<(String, String)> = response
                        .headers
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();

                    let mut body = Vec::new();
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
}
