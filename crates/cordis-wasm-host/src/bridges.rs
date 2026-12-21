//! Pre-wired binary `postcard` [`WasmRpcService`] bridges for core Cordis host services:
//! `http`, `timer`, `logger`, `env`, `server`, and (behind optional Cargo features)
//! `cordis-http`, `ssr`, and `package_manager`.
//!
//! Every bridge uses O(1) method/allowlist lookups (`HashMap` / `HashSet`), strict
//! `postcard::take_from_bytes` decoding (rejecting trailing bytes, zero JSON),
//! and relies on [`crate::host::WasmStoreState`] `Inject` capability enforcement.

#[cfg(feature = "package-manager-bridge")]
use crate::abi::{
    AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse, PackageInfo,
    ResolvePackageRequest, ResolvePackageResponse, SERVICE_PACKAGE_MANAGER,
};
use crate::abi::{
    CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse, EnvListResponse,
    HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse, KvDeleteRequest,
    KvDeleteResponse, KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse,
    KvListKeysRequest, KvListKeysResponse, KvSetRequest, LogRpcLevel, LogRpcRequest,
    RegisterRouteRequest, RegisterRouteResponse, SERVICE_ENV, SERVICE_HTTP, SERVICE_KV,
    SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER, SERVICE_VARIABLES, ScheduleTimerRequest,
    ScheduleTimerResponse, UnregisterRouteRequest, UnregisterRouteResponse, VariableGetRequest,
    VariableGetResponse, VariableListKeysResponse, WasmEventEnvelope, decode_postcard,
    encode_postcard,
};
#[cfg(feature = "ssr-bridge")]
use crate::abi::{
    RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
    RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse,
    RenderTemplateRequest, RenderTemplateResponse, SERVICE_SSR, SlotProviderSource,
    SsrFragmentBody, SsrHeadElement, UnregisterHeadHookRequest, UnregisterHeadHookResponse,
    UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{
    OutboundHostMatcher, WasmEvent, WasmRpcCallerContext, WasmRpcService, format_capability_denial,
};
#[cfg(feature = "ssr-bridge")]
use crate::limits::DEFAULT_MAX_GLOBAL_HEAD_HOOKS;
use crate::limits::{DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS, DEFAULT_MAX_GLOBAL_ROUTES};
use crate::loader::WasmPluginHandle;
#[cfg(feature = "ssr-bridge")]
use crate::loader::WasmPluginHandleSlot;
use cordis_core::{Context, EffectOutput};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use cordis_timer::{CancellationScope, TimerHandle, TimerService};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use url::{Host, Url};

type MethodFn =
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>;

type ContextMethodFn = Arc<
    dyn Fn(&WasmRpcCallerContext, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

fn build_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, MethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new(service_name, move |method, payload| {
        let handler = routes.get(method).cloned();
        let method_owned = method.to_owned();
        Box::pin(async move {
            match handler {
                Some(func) => func(payload).await,
                None => Err(format!(
                    "unknown method \"{method_owned}\" on service \"{service_name}\""
                )),
            }
        })
    })
}

fn build_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, ContextMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_with_context(service_name, move |caller, method, payload| {
        let handler = routes.get(method).cloned();
        let method_owned = method.to_owned();
        let caller = caller.clone();
        Box::pin(async move {
            match handler {
                Some(func) => func(&caller, payload).await,
                None => Err(format!(
                    "unknown method \"{method_owned}\" on service \"{service_name}\""
                )),
            }
        })
    })
}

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

struct OwnedTimer {
    owner_id: Option<u64>,
    handle: Option<TimerHandle>,
}

#[derive(Default)]
struct TimerRegistryInner {
    by_id: HashMap<u64, OwnedTimer>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
}

struct TimerRegistryState {
    next_id: AtomicU64,
    max_global_timers: usize,
    inner: Mutex<TimerRegistryInner>,
}

impl TimerRegistryState {
    fn new(max_global_timers: usize) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            max_global_timers,
            inner: Mutex::new(TimerRegistryInner::default()),
        })
    }

    fn ensure_owner_teardown(
        self: &Arc<Self>,
        caller: &WasmRpcCallerContext,
    ) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
            return Ok(());
        }
        let state = Arc::clone(self);
        if let Err(err) = ctx.effect(
            move || {
                let state = Arc::clone(&state);
                Ok(EffectOutput::sync(move || {
                    state.cancel_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:timer:owner"),
        ) {
            self.inner
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind timer cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

    fn reserve(&self, caller: &WasmRpcCallerContext) -> Result<u64, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.by_id.len() >= self.max_global_timers {
            return Err(format!(
                "timer limit exceeded: global max {} active timers reached",
                self.max_global_timers
            ));
        }
        let owner_id = caller.owner_id();
        if let Some(oid) = owner_id {
            let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
            if owned >= caller.max_active_timers() {
                return Err(format!(
                    "timer limit exceeded: max {} active timers allowed per plugin",
                    caller.max_active_timers()
                ));
            }
        }
        let timer_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard.by_id.insert(
            timer_id,
            OwnedTimer {
                owner_id,
                handle: None,
            },
        );
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(timer_id);
        }
        Ok(timer_id)
    }

    fn attach_handle(&self, timer_id: u64, handle: TimerHandle) {
        let disposed_early = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.by_id.get_mut(&timer_id) {
                entry.handle = Some(handle);
                None
            } else {
                Some(handle)
            }
        };
        if let Some(handle) = disposed_early {
            handle.dispose();
        }
    }

    fn remove_fired(&self, timer_id: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = guard.by_id.remove(&timer_id)
            && let Some(oid) = entry.owner_id
        {
            let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&timer_id);
                set.is_empty()
            } else {
                false
            };
            if empty {
                guard.by_owner.remove(&oid);
            }
        }
    }

    fn cancel_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        timer_id: u64,
    ) -> Result<bool, String> {
        let handle = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = guard.by_id.get(&timer_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && entry.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: timer {timer_id} is owned by another plugin"
                ));
            }
            let entry = guard.by_id.remove(&timer_id).expect("timer present");
            if let Some(oid) = entry.owner_id {
                let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                    set.remove(&timer_id);
                    set.is_empty()
                } else {
                    false
                };
                if empty {
                    guard.by_owner.remove(&oid);
                }
            }
            entry.handle
        };
        if let Some(handle) = handle {
            handle.dispose();
        }
        Ok(true)
    }

    fn cancel_owner(&self, owner_id: u64) {
        let handles: Vec<TimerHandle> = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.remove(&owner_id);
            let Some(ids) = guard.by_owner.remove(&owner_id) else {
                return;
            };
            ids.into_iter()
                .filter_map(|id| guard.by_id.remove(&id).and_then(|entry| entry.handle))
                .collect()
        };
        for handle in handles {
            handle.dispose();
        }
    }

    fn clear_all(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.by_id.clear();
        guard.by_owner.clear();
        guard.hooked_owners.clear();
    }
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge backed by [`cordis_timer::TimerService`].
///
/// Timers scheduled through this bridge are bound to `scope` and to each calling plugin's
/// `cordis-core` fiber: when either `scope.dispose()` or the owning plugin fiber is disposed,
/// pending timeouts and intervals are cancelled automatically.
///
/// Enforces:
/// - Caller deny-by-default `allowed_events` capability check on `event_name`
/// - Event hop-depth limit (`active_event_hops + 1 <= max_event_hops`) propagated on emitted events
/// - Per-plugin and global active timer quotas
/// - Minimum repeating timer interval (`min_timer_interval_ms`) to prevent 0ms interval DoS
/// - Caller ownership verification on `cancel`
///
/// Supported methods:
/// - `"schedule"`: [`ScheduleTimerRequest`] -> [`ScheduleTimerResponse`]
/// - `"cancel"`: [`CancelTimerRequest`] -> [`CancelTimerResponse`]
pub fn timer_rpc_service(scope: CancellationScope, ctx: Context) -> WasmRpcService {
    timer_rpc_service_with_global_limit(scope, ctx, DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS)
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge with an explicit global active timer cap.
pub fn timer_rpc_service_with_global_limit(
    scope: CancellationScope,
    ctx: Context,
    max_global_timers: usize,
) -> WasmRpcService {
    let state = TimerRegistryState::new(max_global_timers);
    let state_for_scope = Arc::clone(&state);
    scope.on_dispose(move || {
        state_for_scope.clear_all();
    });

    let timer = Arc::new(TimerService::new(scope));
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let timer = Arc::clone(&timer);
        let state = Arc::clone(&state);
        let ctx = ctx.clone();
        routes.insert(
            "schedule",
            Arc::new(move |caller, payload| {
                let timer = Arc::clone(&timer);
                let state = Arc::clone(&state);
                let ctx = ctx.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: ScheduleTimerRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if timer.scope().is_disposed() {
                        return Err("timer scope has been disposed".to_owned());
                    }
                    caller.check_event_capability(&req.event_name)?;
                    let next_hops = caller.next_event_hops(&req.event_name)?;
                    if req.repeat && req.delay_ms < caller.min_timer_interval_ms() {
                        return Err(format!(
                            "timer interval {}ms is below minimum allowed {}ms",
                            req.delay_ms,
                            caller.min_timer_interval_ms()
                        ));
                    }
                    state.ensure_owner_teardown(&caller)?;
                    let timer_id = state.reserve(&caller)?;

                    let delay = Duration::from_millis(req.delay_ms);
                    let handle = if req.repeat {
                        let event_name = req.event_name;
                        let event_payload = req.payload;
                        timer.interval_cb(delay, move || {
                            let envelope = WasmEventEnvelope {
                                event_name: event_name.clone(),
                                payload: event_payload.clone(),
                                hops: next_hops,
                            };
                            let _ = ctx.events().emit::<WasmEvent>(&envelope);
                        })
                    } else {
                        let state_cleanup = Arc::clone(&state);
                        let event_name = req.event_name;
                        let event_payload = req.payload;
                        timer.timeout_cb(delay, move || {
                            state_cleanup.remove_fired(timer_id);
                            let envelope = WasmEventEnvelope {
                                event_name,
                                payload: event_payload,
                                hops: next_hops,
                            };
                            let _ = ctx.events().emit::<WasmEvent>(&envelope);
                        })
                    };
                    state.attach_handle(timer_id, handle);
                    encode_postcard(&ScheduleTimerResponse { timer_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let state = Arc::clone(&state);
        routes.insert(
            "cancel",
            Arc::new(move |caller, payload| {
                let state = Arc::clone(&state);
                let caller = caller.clone();
                Box::pin(async move {
                    let req: CancelTimerRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let cancelled = state.cancel_for_caller(&caller, req.timer_id)?;
                    encode_postcard(&CancelTimerResponse { cancelled })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    build_context_routed_service(SERVICE_TIMER, routes)
}

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge forwarding structured log entries
/// into [`cordis_logger::LoggerService`].
///
/// Supported methods:
/// - `"log"`: [`LogRpcRequest`] -> `()`
pub fn logger_rpc_service(logger: Arc<LoggerService>) -> WasmRpcService {
    logger_rpc_service_with_sink(move |entry| {
        let (kind, level) = match entry.level {
            LogRpcLevel::Error => (LoggerType::Error, LoggerLevel::Error.as_u8()),
            LogRpcLevel::Warn => (LoggerType::Warn, LoggerLevel::Warn.as_u8()),
            LogRpcLevel::Info => (LoggerType::Info, LoggerLevel::Info.as_u8()),
            LogRpcLevel::Debug => (LoggerType::Debug, LoggerLevel::Debug.as_u8()),
        };
        let bindings: BTreeMap<String, LogValue> = entry
            .fields
            .into_iter()
            .map(|(k, v)| (k, LogValue::String(v)))
            .collect();
        logger.log_with_bindings(
            kind,
            level,
            vec![LogValue::String(entry.message)],
            &entry.target,
            None,
            None,
            &bindings,
        );
    })
}

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge backed by a custom sink callback.
///
/// Supported methods:
/// - `"log"`: [`LogRpcRequest`] -> `()`
pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
    F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
    let sink = Arc::new(sink);
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "log",
        Arc::new(move |payload| {
            let sink = Arc::clone(&sink);
            Box::pin(async move {
                let entry: LogRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                sink(entry);
                encode_postcard(&()).map_err(|err| err.to_string())
            })
        }),
    );
    build_routed_service(SERVICE_LOGGER, routes)
}

/// Creates a read-only `env` [`WasmRpcService`] bridge guarded by an explicit O(1) key allowlist
/// intersected with each calling plugin's manifest `allowed_env` grant.
///
/// Any request for a key absent from either the host `allowlist` or the calling plugin's
/// `manifest.allowed_env` is rejected with a structured `"capability denied"` error so
/// sandboxed WASM plugins can never read arbitrary host secrets.
///
/// Supported methods:
/// - `"get"`: [`EnvGetRequest`] -> [`EnvGetResponse`]
/// - `"list"`: `()` -> [`EnvListResponse`]
pub fn env_rpc_service<I, S, F>(allowlist: I, lookup: F) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    let allowed: Arc<HashSet<String>> = Arc::new(allowlist.into_iter().map(Into::into).collect());
    let lookup = Arc::new(lookup);

    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let allowed = Arc::clone(&allowed);
        let lookup = Arc::clone(&lookup);
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let allowed = Arc::clone(&allowed);
                let lookup = Arc::clone(&lookup);
                let caller = caller.clone();
                Box::pin(async move {
                    let req: EnvGetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_env_key(&req.key)?;
                    if !allowed.contains(&req.key) {
                        return Err(format_capability_denial(
                            caller.plugin_name(),
                            "env key",
                            &req.key,
                            "allowed_env",
                        ));
                    }
                    let value = lookup(&req.key);
                    encode_postcard(&EnvGetResponse { value }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let allowed = Arc::clone(&allowed);
        routes.insert(
            "list",
            Arc::new(move |caller, payload| {
                let allowed = Arc::clone(&allowed);
                let caller = caller.clone();
                Box::pin(async move {
                    decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                    let mut keys: Vec<String> = allowed
                        .iter()
                        .filter(|key| caller.is_env_key_allowed(key))
                        .cloned()
                        .collect();
                    keys.sort();
                    encode_postcard(&EnvListResponse { keys }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    build_context_routed_service(SERVICE_ENV, routes)
}

/// Creates a read-only `env` [`WasmRpcService`] bridge backed by an explicit in-memory map
/// and an explicit O(1) key allowlist.
pub fn env_rpc_service_from_map<I, S>(
    allowlist: I,
    values: HashMap<String, String>,
) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    env_rpc_service(allowlist, move |key| values.get(key).cloned())
}

/// Creates a read-only `env` [`WasmRpcService`] bridge backed by `std::env::var`
/// and restricted strictly to the explicit O(1) `allowlist`.
pub fn env_rpc_service_process<I, S>(allowlist: I) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    env_rpc_service(allowlist, |key| std::env::var(key).ok())
}

/// A route registered by a WASM plugin through the `server` RPC bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWasmRoute {
    /// Unique host-assigned route ID.
    pub route_id: u64,
    /// Owning plugin fiber ID (`None` for routes registered directly by trusted host code).
    pub owner_id: Option<u64>,
    /// Uppercase HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Route path (e.g. `"/api/v1/echo"`).
    pub path: String,
    /// Guest event name invoked via `lifecycle.on-event`.
    pub event_name: String,
}

const STACK_METHOD_LEN: usize = 32;

#[inline]
fn with_upper_ascii_method<R>(method: &str, f: impl FnOnce(&str) -> R) -> R {
    if !method.bytes().any(|b| b.is_ascii_lowercase()) {
        return f(method);
    }
    let bytes = method.as_bytes();
    if bytes.len() <= STACK_METHOD_LEN {
        let mut buf = [0u8; STACK_METHOD_LEN];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_uppercase();
        }
        let upper =
            std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII uppercasing preserves UTF-8");
        f(upper)
    } else {
        let upper = method.to_ascii_uppercase();
        f(&upper)
    }
}

#[derive(Default)]
struct RouteRegistryInner {
    by_id: HashMap<u64, RegisteredWasmRoute>,
    by_key: HashMap<String, HashMap<String, u64>>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
    #[cfg(feature = "ntex")]
    mounted: HashMap<u64, Arc<cordis_server::HttpRoute>>,
}

impl RouteRegistryInner {
    #[inline]
    fn get_route_id(&self, upper_method: &str, path: &str) -> Option<u64> {
        self.by_key.get(upper_method)?.get(path).copied()
    }

    fn insert_key(&mut self, upper_method: String, path: String, route_id: u64) -> Option<u64> {
        self.by_key
            .entry(upper_method)
            .or_default()
            .insert(path, route_id)
    }

    fn remove_key(&mut self, upper_method: &str, path: &str) {
        let empty = if let Some(paths) = self.by_key.get_mut(upper_method) {
            paths.remove(path);
            paths.is_empty()
        } else {
            false
        };
        if empty {
            self.by_key.remove(upper_method);
        }
    }
}

/// O(1) thread-safe HTTP route registry shared between [`server_rpc_service`] and host dispatchers.
///
/// Tracks owning plugin/fiber identity per route, prevents cross-plugin route hijacking and
/// cross-plugin deletion, enforces per-plugin and global route limits, and automatically
/// cleans up routes on plugin/fiber teardown.
#[derive(Clone)]
pub struct ServerRouteRegistry {
    next_id: Arc<AtomicU64>,
    max_routes_per_plugin: Option<usize>,
    max_global_routes: usize,
    inner: Arc<RwLock<RouteRegistryInner>>,
    #[cfg(feature = "ntex")]
    http_bridge: Option<crate::http::WasmHttpBridge>,
    #[cfg(feature = "ntex")]
    default_route_options: cordis_server::RouteOptions,
}

impl Default for ServerRouteRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerRouteRegistry {
    /// Creates an empty [`ServerRouteRegistry`] with default route limits.
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: None,
            max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
            #[cfg(feature = "ntex")]
            http_bridge: None,
            #[cfg(feature = "ntex")]
            default_route_options: cordis_server::RouteOptions::default(),
        }
    }

    /// Creates an empty [`ServerRouteRegistry`] with explicit per-plugin and global route caps.
    pub fn with_limits(max_routes_per_plugin: usize, max_global_routes: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: Some(max_routes_per_plugin),
            max_global_routes,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
            #[cfg(feature = "ntex")]
            http_bridge: None,
            #[cfg(feature = "ntex")]
            default_route_options: cordis_server::RouteOptions::default(),
        }
    }

    /// Creates a [`ServerRouteRegistry`] connected directly to a live [`crate::http::WasmHttpBridge`].
    ///
    /// Routes registered via `server::register_route` are mounted live onto the underlying
    /// `cordis-server::Server` with full path parameter, ACL, body-limit, and fiber-teardown support.
    #[cfg(feature = "ntex")]
    pub fn with_http_bridge(bridge: crate::http::WasmHttpBridge) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: None,
            max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
            http_bridge: Some(bridge),
            default_route_options: cordis_server::RouteOptions::default(),
        }
    }

    /// Creates a [`ServerRouteRegistry`] connected to a live [`crate::http::WasmHttpBridge`]
    /// with explicit per-plugin and global route caps.
    #[cfg(feature = "ntex")]
    pub fn with_http_bridge_and_limits(
        bridge: crate::http::WasmHttpBridge,
        max_routes_per_plugin: usize,
        max_global_routes: usize,
    ) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: Some(max_routes_per_plugin),
            max_global_routes,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
            http_bridge: Some(bridge),
            default_route_options: cordis_server::RouteOptions::default(),
        }
    }

    /// Sets default [`cordis_server::RouteOptions`] (e.g. `body_limit`) applied to every
    /// live route mounted through this registry's [`crate::http::WasmHttpBridge`].
    #[cfg(feature = "ntex")]
    pub fn with_default_route_options(mut self, options: cordis_server::RouteOptions) -> Self {
        self.default_route_options = options;
        self
    }

    fn ensure_owner_teardown(&self, caller: &WasmRpcCallerContext) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
            return Ok(());
        }
        let registry = self.clone();
        if let Err(err) = ctx.effect(
            move || {
                let registry = registry.clone();
                Ok(EffectOutput::sync(move || {
                    registry.unregister_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:server:routes"),
        ) {
            self.inner
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind route cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

    /// Registers `(method, path) -> event_name` directly as trusted host code in O(1) time
    /// and returns its assigned `route_id`.
    pub fn register(
        &self,
        method: impl Into<String>,
        path: impl Into<String>,
        event_name: impl Into<String>,
    ) -> u64 {
        let route_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let route = RegisteredWasmRoute {
            route_id,
            owner_id: None,
            method: method.into().to_ascii_uppercase(),
            path: path.into(),
            event_name: event_name.into(),
        };
        #[cfg(feature = "ntex")]
        let replaced_mounted: Option<Arc<cordis_server::HttpRoute>>;
        {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            #[cfg(feature = "ntex")]
            let mut prev_mounted = None;
            if let Some(prev_id) =
                guard.insert_key(route.method.clone(), route.path.clone(), route_id)
            {
                #[cfg(feature = "ntex")]
                {
                    prev_mounted = guard.mounted.remove(&prev_id);
                }
                if let Some(prev) = guard.by_id.remove(&prev_id)
                    && let Some(prev_owner) = prev.owner_id
                {
                    let empty = if let Some(set) = guard.by_owner.get_mut(&prev_owner) {
                        set.remove(&prev_id);
                        set.is_empty()
                    } else {
                        false
                    };
                    if empty {
                        guard.by_owner.remove(&prev_owner);
                    }
                }
            }
            guard.by_id.insert(route_id, route);
            #[cfg(feature = "ntex")]
            {
                replaced_mounted = prev_mounted;
            }
        }
        #[cfg(feature = "ntex")]
        if let Some(live_route) = replaced_mounted {
            live_route.dispose();
        }
        route_id
    }

    /// Registers `(method, path) -> event_name` enforcing caller ownership isolation,
    /// per-plugin and global route caps, live `cordis-server` route mounting (when connected
    /// to a [`crate::http::WasmHttpBridge`]), and fiber-scoped teardown cleanup in O(1) time.
    pub fn register_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        method: impl Into<String>,
        path: impl Into<String>,
        event_name: impl Into<String>,
    ) -> Result<u64, String> {
        let method = method.into().to_ascii_uppercase();
        let path = path.into();
        let event_name = event_name.into();
        let owner_id = caller.owner_id();

        self.ensure_owner_teardown(caller)?;

        #[cfg(feature = "ntex")]
        let replaced_mounted: Option<Arc<cordis_server::HttpRoute>>;
        let route_id = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());

            let replacing_id = if let Some(existing_id) = guard.get_route_id(&method, &path) {
                if let Some(existing) = guard.by_id.get(&existing_id)
                    && owner_id.is_some()
                    && existing.owner_id != owner_id
                {
                    return Err(format!(
                        "permission denied: route \"{method} {path}\" is already owned by another plugin"
                    ));
                }
                Some(existing_id)
            } else {
                None
            };

            if replacing_id.is_none() {
                if guard.by_id.len() >= self.max_global_routes {
                    return Err(format!(
                        "route limit exceeded: global max {} routes reached",
                        self.max_global_routes
                    ));
                }
                if let Some(oid) = owner_id {
                    let effective_cap = self
                        .max_routes_per_plugin
                        .map_or(caller.max_routes_per_plugin(), |cap| {
                            cap.min(caller.max_routes_per_plugin())
                        });
                    let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
                    if owned >= effective_cap {
                        return Err(format!(
                            "route limit exceeded: max {effective_cap} routes allowed per plugin"
                        ));
                    }
                }
            }

            let route_id = self.next_id.fetch_add(1, Ordering::Relaxed);
            #[cfg(feature = "ntex")]
            let mut prev_mounted = None;
            if let Some(prev_id) = replacing_id {
                #[cfg(feature = "ntex")]
                {
                    prev_mounted = guard.mounted.remove(&prev_id);
                }
                if let Some(prev) = guard.by_id.remove(&prev_id)
                    && let Some(prev_owner) = prev.owner_id
                {
                    let empty = if let Some(set) = guard.by_owner.get_mut(&prev_owner) {
                        set.remove(&prev_id);
                        set.is_empty()
                    } else {
                        false
                    };
                    if empty {
                        guard.by_owner.remove(&prev_owner);
                    }
                }
            }

            guard.insert_key(method.clone(), path.clone(), route_id);
            let route = RegisteredWasmRoute {
                route_id,
                owner_id,
                method: method.clone(),
                path: path.clone(),
                event_name: event_name.clone(),
            };
            guard.by_id.insert(route_id, route);
            if let Some(oid) = owner_id {
                guard.by_owner.entry(oid).or_default().insert(route_id);
            }
            #[cfg(feature = "ntex")]
            {
                replaced_mounted = prev_mounted;
            }
            route_id
        };

        #[cfg(feature = "ntex")]
        if let Some(live_route) = replaced_mounted {
            live_route.dispose();
        }

        #[cfg(feature = "ntex")]
        if let Some(ref bridge) = self.http_bridge
            && let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle())
        {
            match bridge.register_route_from_slot(
                ctx,
                &method,
                path.as_str(),
                event_name.as_str(),
                slot.clone(),
                self.default_route_options.clone(),
            ) {
                Ok(live_route) => {
                    let disposed_early = {
                        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                        if guard.by_id.contains_key(&route_id) {
                            guard.mounted.insert(route_id, live_route);
                            None
                        } else {
                            Some(live_route)
                        }
                    };
                    if let Some(live_route) = disposed_early {
                        live_route.dispose();
                    }
                }
                Err(err) => {
                    let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                    if let Some(route) = guard.by_id.remove(&route_id) {
                        if guard.get_route_id(&route.method, &route.path) == Some(route_id) {
                            guard.remove_key(&route.method, &route.path);
                        }
                        if let Some(oid) = route.owner_id {
                            let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                                set.remove(&route_id);
                                set.is_empty()
                            } else {
                                false
                            };
                            if empty {
                                guard.by_owner.remove(&oid);
                            }
                        }
                    }
                    return Err(format!("failed to mount live HTTP route: {err}"));
                }
            }
        }

        Ok(route_id)
    }

    /// Removes a route by `route_id` directly as trusted host code in O(1) time.
    /// Returns `true` if it existed.
    pub fn unregister(&self, route_id: u64) -> bool {
        self.unregister_for_caller(&WasmRpcCallerContext::host(), route_id)
            .unwrap_or(false)
    }

    /// Removes a route by `route_id` in O(1) time after verifying caller ownership.
    pub fn unregister_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        route_id: u64,
    ) -> Result<bool, String> {
        #[cfg(feature = "ntex")]
        let mounted_route: Option<Arc<cordis_server::HttpRoute>>;
        {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            let Some(route) = guard.by_id.get(&route_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && route.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: route {route_id} is owned by another plugin"
                ));
            }
            let route = guard.by_id.remove(&route_id).expect("route present");
            guard.remove_key(&route.method, &route.path);
            #[cfg(feature = "ntex")]
            {
                mounted_route = guard.mounted.remove(&route_id);
            }
            if let Some(oid) = route.owner_id {
                let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                    set.remove(&route_id);
                    set.is_empty()
                } else {
                    false
                };
                if empty {
                    guard.by_owner.remove(&oid);
                }
            }
        }
        #[cfg(feature = "ntex")]
        if let Some(live_route) = mounted_route {
            live_route.dispose();
        }
        Ok(true)
    }

    /// Removes all routes owned by `owner_id` (e.g. on plugin/fiber teardown) and returns
    /// the number of routes removed.
    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        #[cfg(feature = "ntex")]
        let mut mounted_routes: Vec<Arc<cordis_server::HttpRoute>> = Vec::new();
        let removed = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.remove(&owner_id);
            let Some(route_ids) = guard.by_owner.remove(&owner_id) else {
                return 0;
            };
            let mut removed = 0usize;
            for route_id in route_ids {
                if let Some(route) = guard.by_id.remove(&route_id) {
                    guard.remove_key(&route.method, &route.path);
                    removed += 1;
                }
                #[cfg(feature = "ntex")]
                if let Some(live_route) = guard.mounted.remove(&route_id) {
                    mounted_routes.push(live_route);
                }
            }
            removed
        };
        #[cfg(feature = "ntex")]
        for live_route in mounted_routes {
            live_route.dispose();
        }
        removed
    }

    /// Returns the number of routes currently owned by `owner_id` in O(1) time.
    pub fn owner_route_count(&self, owner_id: u64) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    /// Looks up a registered route by `(method, path)` in O(1) time without heap allocations
    /// for standard ASCII HTTP methods.
    pub fn lookup(&self, method: &str, path: &str) -> Option<RegisteredWasmRoute> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let route_id = with_upper_ascii_method(method, |upper| guard.get_route_id(upper, path))?;
        guard.by_id.get(&route_id).cloned()
    }

    /// Returns the number of currently registered routes.
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    /// Returns `true` if no routes are currently registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Dispatches an [`HttpRequestEnvelope`] to the matching route on `handle` over `postcard`.
    /// Returns `404` if no route matches `(request.method, request.path)`.
    pub async fn dispatch(
        &self,
        handle: &WasmPluginHandle,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let Some(route) = self.lookup(&request.method, &request.path) else {
            return Ok(HttpResponseEnvelope::new(404, b"route not found".to_vec()));
        };
        let encoded_req = encode_postcard(request)?;
        let encoded_res = handle.call_event(&route.event_name, encoded_req).await?;
        decode_postcard(&encoded_res).map_err(|err| {
            err.with_context(
                WasmErrorContext::new(handle.name(), WasmLifecycleStage::Decode)
                    .with_event(route.event_name),
            )
        })
    }
}

/// Creates a pre-wired `server` [`WasmRpcService`] bridge backed by [`ServerRouteRegistry`].
///
/// Supported methods:
/// - `"register_route"`: [`RegisterRouteRequest`] -> [`RegisterRouteResponse`]
/// - `"unregister_route"`: [`UnregisterRouteRequest`] -> [`UnregisterRouteResponse`]
pub fn server_rpc_service(registry: ServerRouteRegistry) -> WasmRpcService {
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let registry = registry.clone();
        routes.insert(
            "register_route",
            Arc::new(move |caller, payload| {
                let registry = registry.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: RegisterRouteRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if req.method.trim().is_empty()
                        || req.path.trim().is_empty()
                        || req.event_name.trim().is_empty()
                    {
                        return Err(
                            "route method, path, and event_name must be non-empty".to_owned()
                        );
                    }
                    let route_id = registry.register_for_caller(
                        &caller,
                        req.method,
                        req.path,
                        req.event_name,
                    )?;
                    encode_postcard(&RegisterRouteResponse { route_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "unregister_route",
        Arc::new(move |caller, payload| {
            let registry = registry.clone();
            let caller = caller.clone();
            Box::pin(async move {
                let req: UnregisterRouteRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let removed = registry.unregister_for_caller(&caller, req.route_id)?;
                encode_postcard(&UnregisterRouteResponse { removed }).map_err(|err| err.to_string())
            })
        }),
    );

    build_context_routed_service(SERVICE_SERVER, routes)
}

/// Convenience constructor creating a live `server` [`WasmRpcService`] backed by a
/// [`ServerRouteRegistry`] connected to `bridge`.
#[cfg(feature = "ntex")]
pub fn server_rpc_service_with_bridge(bridge: crate::http::WasmHttpBridge) -> WasmRpcService {
    server_rpc_service(ServerRouteRegistry::with_http_bridge(bridge))
}

/// Default maximum byte length permitted for untrusted WASM guest template/slot output (64 KiB).
#[cfg(feature = "ssr-bridge")]
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Default maximum layout slot providers a single WASM plugin may register concurrently.
#[cfg(feature = "ssr-bridge")]
pub const DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN: usize = 64;

/// Default global maximum layout slot providers across all plugins in an [`SsrBridge`].
#[cfg(feature = "ssr-bridge")]
pub const DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS: usize = 1024;

/// Escapes untrusted WASM guest text using [`cordis_ssr::escape_text`] and enforces
/// a strict `max_output_bytes` byte cap on both the raw input and escaped output.
#[cfg(feature = "ssr-bridge")]
pub fn sanitize_guest_output(raw: &str, max_output_bytes: usize) -> Result<String, String> {
    if raw.len() > max_output_bytes {
        return Err(format!(
            "guest output exceeds MAX_OUTPUT limit ({} > {max_output_bytes} bytes)",
            raw.len()
        ));
    }
    let escaped = cordis_ssr::escape_text(raw);
    if escaped.len() > max_output_bytes {
        return Err(format!(
            "escaped guest output exceeds MAX_OUTPUT limit ({} > {max_output_bytes} bytes)",
            escaped.len()
        ));
    }
    Ok(escaped.into_owned())
}

/// Async fragment renderer callback registered on [`SsrBridge`].
#[cfg(feature = "ssr-bridge")]
pub type SsrFragmentRenderer = Arc<
    dyn Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// Async template renderer callback registered on [`SsrBridge`] for `ssr::render_template`.
#[cfg(feature = "ssr-bridge")]
pub type SsrTemplateRenderer = Arc<
    dyn Fn(RenderTemplateRequest) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// A named layout slot provider registered by a WASM plugin through the `ssr` RPC bridge.
#[cfg(feature = "ssr-bridge")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredSlotProvider {
    /// Unique host-assigned slot provider ID.
    pub slot_id: u64,
    /// Owning plugin fiber ID (`None` for trusted host registrations).
    pub owner_id: Option<u64>,
    /// Target named layout slot (e.g. `"sidebar"`, `"footer"`).
    pub slot_name: String,
    /// Untrusted guest text or dynamic event name (always escaped on host).
    pub source: SlotProviderSource,
    /// Ordering priority within the slot (lower values render earlier).
    pub priority: i32,
}

#[cfg(feature = "ssr-bridge")]
#[derive(Default)]
struct SsrSlotsInner {
    by_id: HashMap<u64, RegisteredSlotProvider>,
    handles: HashMap<u64, WasmPluginHandleSlot>,
    by_slot: HashMap<String, HashSet<u64>>,
    by_owner: HashMap<u64, HashSet<u64>>,
}

/// A `<head>` rendering hook registered by a WASM plugin through the `ssr` RPC bridge.
#[cfg(feature = "ssr-bridge")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredHeadHook {
    /// Unique host-assigned hook ID.
    pub hook_id: u64,
    /// Owning plugin fiber ID (`None` for trusted host registrations).
    pub owner_id: Option<u64>,
    /// Guest event name invoked via `lifecycle.on-event`.
    pub event_name: String,
    /// Ordering priority (lower values execute earlier).
    pub priority: i32,
}

#[cfg(feature = "ssr-bridge")]
const DEFAULT_MAX_CONCURRENT_HEAD_HOOKS: usize = 16;

#[cfg(feature = "ssr-bridge")]
type SortedHeadHooksSnapshot = Arc<[(RegisteredHeadHook, Option<WasmPluginHandleSlot>)]>;

#[cfg(feature = "ssr-bridge")]
struct SsrHooksInner {
    by_id: HashMap<u64, RegisteredHeadHook>,
    handles: HashMap<u64, WasmPluginHandleSlot>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
    sorted_snapshot: SortedHeadHooksSnapshot,
}

#[cfg(feature = "ssr-bridge")]
impl Default for SsrHooksInner {
    fn default() -> Self {
        Self {
            by_id: HashMap::new(),
            handles: HashMap::new(),
            by_owner: HashMap::new(),
            hooked_owners: HashSet::new(),
            sorted_snapshot: Arc::from([]),
        }
    }
}

#[cfg(feature = "ssr-bridge")]
impl SsrHooksInner {
    fn rebuild_snapshot(&mut self) {
        let mut entries: Vec<(RegisteredHeadHook, Option<WasmPluginHandleSlot>)> = self
            .by_id
            .values()
            .map(|hook| (hook.clone(), self.handles.get(&hook.hook_id).cloned()))
            .collect();
        entries.sort_by_key(|(h, _)| (h.priority, h.hook_id));
        self.sorted_snapshot = Arc::from(entries);
    }
}

/// Thread-safe SSR fragment, template, `<head>` hook, and layout slot bridge shared
/// between [`ssr_rpc_service`] and the host's [`cordis_ssr`] renderer.
#[cfg(feature = "ssr-bridge")]
#[derive(Clone)]
pub struct SsrBridge {
    next_id: Arc<AtomicU64>,
    max_head_hooks_per_plugin: Option<usize>,
    max_global_head_hooks: usize,
    max_slot_providers_per_plugin: usize,
    max_global_slot_providers: usize,
    max_output_bytes: usize,
    renderers: Arc<RwLock<HashMap<String, SsrFragmentRenderer>>>,
    default_renderer: Arc<RwLock<Option<SsrFragmentRenderer>>>,
    template_renderer: Arc<RwLock<Option<SsrTemplateRenderer>>>,
    hooks: Arc<RwLock<SsrHooksInner>>,
    slots: Arc<RwLock<SsrSlotsInner>>,
}

#[cfg(feature = "ssr-bridge")]
impl Default for SsrBridge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "ssr-bridge")]
impl SsrBridge {
    /// Creates an empty [`SsrBridge`] with default `<head>` hook, slot provider, and output caps.
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_head_hooks_per_plugin: None,
            max_global_head_hooks: DEFAULT_MAX_GLOBAL_HEAD_HOOKS,
            max_slot_providers_per_plugin: DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN,
            max_global_slot_providers: DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            renderers: Arc::new(RwLock::new(HashMap::new())),
            default_renderer: Arc::new(RwLock::new(None)),
            template_renderer: Arc::new(RwLock::new(None)),
            hooks: Arc::new(RwLock::new(SsrHooksInner::default())),
            slots: Arc::new(RwLock::new(SsrSlotsInner::default())),
        }
    }

    /// Creates an empty [`SsrBridge`] with explicit per-plugin and global `<head>` hook caps.
    pub fn with_limits(max_head_hooks_per_plugin: usize, max_global_head_hooks: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_head_hooks_per_plugin: Some(max_head_hooks_per_plugin),
            max_global_head_hooks,
            max_slot_providers_per_plugin: DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN,
            max_global_slot_providers: DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            renderers: Arc::new(RwLock::new(HashMap::new())),
            default_renderer: Arc::new(RwLock::new(None)),
            template_renderer: Arc::new(RwLock::new(None)),
            hooks: Arc::new(RwLock::new(SsrHooksInner::default())),
            slots: Arc::new(RwLock::new(SsrSlotsInner::default())),
        }
    }

    /// Configures per-plugin and global layout slot provider registration quotas.
    pub fn with_slot_limits(
        mut self,
        max_slot_providers_per_plugin: usize,
        max_global_slot_providers: usize,
    ) -> Self {
        self.max_slot_providers_per_plugin = max_slot_providers_per_plugin;
        self.max_global_slot_providers = max_global_slot_providers;
        self
    }

    /// Configures the maximum byte cap (`MAX_OUTPUT`) enforced on template and guest slot output.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Returns the configured `MAX_OUTPUT` byte cap.
    pub fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    /// Sets the host template renderer invoked by `ssr::render_template`.
    pub fn set_template_renderer<F>(&self, renderer: F)
    where
        F: Fn(RenderTemplateRequest) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        *self
            .template_renderer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(renderer));
    }

    /// Builder-style helper for setting the host template renderer.
    pub fn with_template_renderer<F>(self, renderer: F) -> Self
    where
        F: Fn(RenderTemplateRequest) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.set_template_renderer(renderer);
        self
    }

    /// Wires `ssr::render_template` directly to a host [`cordis_template::TemplateService`].
    ///
    /// Decodes `postcard`-encoded `HashMap<String, TemplateValue>` props (empty bytes default
    /// to an empty map) and renders the compiled template on the host.
    #[cfg(feature = "template-bridge")]
    pub fn with_template_service(self, service: Arc<cordis_template::TemplateService>) -> Self {
        self.set_template_renderer(move |req| {
            let service = Arc::clone(&service);
            Box::pin(async move {
                let props: HashMap<String, cordis_template::TemplateValue> = if req.props.is_empty()
                {
                    HashMap::new()
                } else {
                    decode_postcard(&req.props).map_err(|err| err.to_string())?
                };
                let rendered = service
                    .render(&req.template_id, &props)
                    .map_err(|err| err.to_string())?;
                Ok(RenderTemplateResponse {
                    html: rendered.html,
                })
            })
        });
        self
    }

    /// Registers an async renderer for a named SSR fragment (O(1) lookup).
    pub fn register_fragment<F>(&self, name: impl Into<String>, renderer: F)
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.renderers
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name.into(), Arc::new(renderer));
    }

    /// Builder-style helper for registering a named SSR fragment renderer.
    pub fn with_fragment<F>(self, name: impl Into<String>, renderer: F) -> Self
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.register_fragment(name, renderer);
        self
    }

    /// Sets a fallback renderer invoked when no named fragment renderer matches.
    pub fn set_default_renderer<F>(&self, renderer: F)
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        *self
            .default_renderer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(renderer));
    }

    /// Builder-style helper for setting a fallback SSR fragment renderer.
    pub fn with_default_renderer<F>(self, renderer: F) -> Self
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.set_default_renderer(renderer);
        self
    }

    /// Converts a wire [`SsrHeadElement`] into a [`cordis_ssr::HeadElement`].
    pub fn to_ssr_head_element(element: &SsrHeadElement) -> cordis_ssr::HeadElement {
        match element {
            SsrHeadElement::Meta { name, content } => cordis_ssr::HeadElement::Meta {
                name: name.clone(),
                content: content.clone(),
            },
            SsrHeadElement::Link { rel, href } => cordis_ssr::HeadElement::Link {
                rel: rel.clone(),
                href: href.clone(),
            },
            SsrHeadElement::Style(css) => cordis_ssr::HeadElement::Style(css.clone()),
        }
    }

    /// Converts a wire [`SsrFragmentBody`] into a [`cordis_ssr::FragmentBody`].
    pub fn to_ssr_fragment_body(body: &SsrFragmentBody) -> cordis_ssr::FragmentBody {
        match body {
            SsrFragmentBody::Text(text) => cordis_ssr::FragmentBody::Text(text.clone()),
            SsrFragmentBody::Markup(markup) => cordis_ssr::FragmentBody::Markup(markup.clone()),
            SsrFragmentBody::Error(err) => cordis_ssr::FragmentBody::Error(err.clone()),
        }
    }

    /// Returns all currently registered `<head>` hooks ordered by `(priority, hook_id)`.
    pub fn hooks(&self) -> Vec<RegisteredHeadHook> {
        let snapshot = {
            let guard = self.hooks.read().unwrap_or_else(|p| p.into_inner());
            Arc::clone(&guard.sorted_snapshot)
        };
        snapshot.iter().map(|(hook, _)| hook.clone()).collect()
    }

    /// Returns the number of currently registered `<head>` hooks.
    pub fn hook_count(&self) -> usize {
        self.hooks
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    /// Returns the number of `<head>` hooks currently owned by `owner_id` in O(1) time.
    pub fn owner_hook_count(&self, owner_id: u64) -> usize {
        self.hooks
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    /// Returns the total number of registered layout slot providers in O(1) time.
    pub fn slot_provider_count(&self) -> usize {
        self.slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    /// Returns the number of layout slot providers currently owned by `owner_id` in O(1) time.
    pub fn owner_slot_provider_count(&self, owner_id: u64) -> usize {
        self.slots
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    /// Looks up all registered providers for `slot_name` in O(1) hash lookup time,
    /// returned in deterministic `(priority, slot_id)` order.
    pub fn slot_providers(&self, slot_name: &str) -> Vec<RegisteredSlotProvider> {
        let guard = self.slots.read().unwrap_or_else(|p| p.into_inner());
        let Some(ids) = guard.by_slot.get(slot_name) else {
            return Vec::new();
        };
        let mut providers: Vec<RegisteredSlotProvider> = ids
            .iter()
            .filter_map(|id| guard.by_id.get(id).cloned())
            .collect();
        providers.sort_by_key(|p| (p.priority, p.slot_id));
        providers
    }

    /// Renders all guest providers registered for `slot_name` in deterministic `(priority, slot_id)`
    /// order. All guest output is treated as untrusted, HTML-escaped with [`cordis_ssr::escape_text`],
    /// and bounded by `self.max_output_bytes`.
    pub async fn render_slot(&self, slot_name: &str, payload: &[u8]) -> Result<String, String> {
        let entries: Vec<(RegisteredSlotProvider, Option<WasmPluginHandleSlot>)> = {
            let guard = self.slots.read().unwrap_or_else(|p| p.into_inner());
            let Some(ids) = guard.by_slot.get(slot_name) else {
                return Ok(String::new());
            };
            let mut list: Vec<(RegisteredSlotProvider, Option<WasmPluginHandleSlot>)> = ids
                .iter()
                .filter_map(|id| {
                    guard
                        .by_id
                        .get(id)
                        .cloned()
                        .map(|p| (p, guard.handles.get(id).cloned()))
                })
                .collect();
            list.sort_by_key(|(p, _)| (p.priority, p.slot_id));
            list
        };

        let mut combined = String::new();
        for (provider, handle_slot) in entries {
            let raw_text = match &provider.source {
                SlotProviderSource::Text(text) => text.clone(),
                SlotProviderSource::Event(event_name) => {
                    let Some(handle) = handle_slot.as_ref().and_then(WasmPluginHandleSlot::get)
                    else {
                        continue;
                    };
                    let resp_bytes = handle
                        .call_event_bytes(event_name, payload)
                        .await
                        .map_err(|err| err.to_string())?;
                    decode_postcard::<String>(&resp_bytes).map_err(|err| err.to_string())?
                }
            };
            let escaped = sanitize_guest_output(&raw_text, self.max_output_bytes)?;
            if combined.len().saturating_add(escaped.len()) > self.max_output_bytes {
                return Err(format!(
                    "combined slot \"{slot_name}\" output exceeds MAX_OUTPUT limit ({} > {} bytes)",
                    combined.len().saturating_add(escaped.len()),
                    self.max_output_bytes
                ));
            }
            combined.push_str(&escaped);
        }
        Ok(combined)
    }

    /// Invokes all registered guest `<head>` hooks concurrently (bounded by
    /// `DEFAULT_MAX_CONCURRENT_HEAD_HOOKS`), collects their escaped
    /// [`cordis_ssr::HeadElement`] contributions in deterministic `(priority, hook_id)` order,
    /// and applies canonical O(1) head deduplication via [`cordis_ssr::dedupe_head_elements`].
    pub async fn collect_head_elements(
        &self,
        page: &cordis_ssr::PageInfo,
    ) -> Vec<cordis_ssr::HeadElement> {
        let snapshot = {
            let guard = self.hooks.read().unwrap_or_else(|p| p.into_inner());
            Arc::clone(&guard.sorted_snapshot)
        };
        if snapshot.is_empty() {
            return Vec::new();
        }

        let payload = match encode_postcard(&(&page.path, &page.title)) {
            Ok(bytes) => bytes,
            Err(_) => return Vec::new(),
        };
        let payload_ref = payload.as_slice();

        let mut per_hook = futures_util::stream::iter(snapshot.iter().map(|(hook, slot)| async {
            let handle = slot.as_ref().and_then(WasmPluginHandleSlot::get)?;
            let resp_bytes = handle
                .call_event_bytes(&hook.event_name, payload_ref)
                .await
                .ok()?;
            decode_postcard::<Vec<SsrHeadElement>>(&resp_bytes).ok()
        }))
        .buffered(DEFAULT_MAX_CONCURRENT_HEAD_HOOKS);

        let mut raw_elements = Vec::new();
        while let Some(maybe_elements) = per_hook.next().await {
            if let Some(wire_elements) = maybe_elements {
                raw_elements.extend(wire_elements.iter().map(Self::to_ssr_head_element));
            }
        }
        cordis_ssr::dedupe_head_elements(raw_elements)
    }

    fn ensure_owner_teardown(&self, caller: &WasmRpcCallerContext) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
            return Ok(());
        }
        let bridge = self.clone();
        if let Err(err) = ctx.effect(
            move || {
                let bridge = bridge.clone();
                Ok(EffectOutput::sync(move || {
                    bridge.unregister_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:ssr:head-hooks"),
        ) {
            self.hooks
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind ssr head-hook cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

    fn register_head_hook_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        event_name: String,
        priority: i32,
    ) -> Result<u64, String> {
        if event_name.trim().is_empty() {
            return Err("ssr head hook event_name must be non-empty".to_owned());
        }
        self.ensure_owner_teardown(caller)?;
        let owner_id = caller.owner_id();
        let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
        if guard.by_id.len() >= self.max_global_head_hooks {
            return Err(format!(
                "ssr head hook limit exceeded: global max {} head hooks reached",
                self.max_global_head_hooks
            ));
        }
        if let Some(oid) = owner_id {
            let effective_cap = self
                .max_head_hooks_per_plugin
                .map_or(caller.max_head_hooks_per_plugin(), |cap| {
                    cap.min(caller.max_head_hooks_per_plugin())
                });
            let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
            if owned >= effective_cap {
                return Err(format!(
                    "ssr head hook limit exceeded: max {effective_cap} head hooks allowed per plugin"
                ));
            }
        }
        let hook_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard.by_id.insert(
            hook_id,
            RegisteredHeadHook {
                hook_id,
                owner_id,
                event_name,
                priority,
            },
        );
        if let Some(slot) = caller.plugin_handle() {
            guard.handles.insert(hook_id, slot.clone());
        }
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(hook_id);
        }
        guard.rebuild_snapshot();
        Ok(hook_id)
    }

    fn unregister_head_hook_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        hook_id: u64,
    ) -> Result<bool, String> {
        let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
        let Some(existing) = guard.by_id.get(&hook_id) else {
            return Ok(false);
        };
        if caller.owner_id().is_some() && existing.owner_id != caller.owner_id() {
            return Err(format!(
                "permission denied: ssr head hook {hook_id} is owned by another plugin"
            ));
        }
        let removed = guard.by_id.remove(&hook_id).expect("hook present");
        guard.handles.remove(&hook_id);
        if let Some(oid) = removed.owner_id {
            let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&hook_id);
                set.is_empty()
            } else {
                false
            };
            if empty {
                guard.by_owner.remove(&oid);
            }
        }
        guard.rebuild_snapshot();
        Ok(true)
    }

    fn register_slot_provider_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        slot_name: String,
        source: SlotProviderSource,
        priority: i32,
    ) -> Result<u64, String> {
        if slot_name.trim().is_empty() {
            return Err("ssr slot_name must be non-empty".to_owned());
        }
        match &source {
            SlotProviderSource::Text(text) => {
                // Validate untrusted guest text against MAX_OUTPUT immediately at registration.
                sanitize_guest_output(text, self.max_output_bytes)?;
            }
            SlotProviderSource::Event(event_name) => {
                if event_name.trim().is_empty() {
                    return Err("ssr slot provider event_name must be non-empty".to_owned());
                }
            }
        }
        self.ensure_owner_teardown(caller)?;
        let owner_id = caller.owner_id();
        let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
        if guard.by_id.len() >= self.max_global_slot_providers {
            return Err(format!(
                "ssr slot provider limit exceeded: global max {} slot providers reached",
                self.max_global_slot_providers
            ));
        }
        if let Some(oid) = owner_id {
            let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
            if owned >= self.max_slot_providers_per_plugin {
                return Err(format!(
                    "ssr slot provider limit exceeded: max {} slot providers allowed per plugin",
                    self.max_slot_providers_per_plugin
                ));
            }
        }
        let slot_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard
            .by_slot
            .entry(slot_name.clone())
            .or_default()
            .insert(slot_id);
        guard.by_id.insert(
            slot_id,
            RegisteredSlotProvider {
                slot_id,
                owner_id,
                slot_name,
                source,
                priority,
            },
        );
        if let Some(slot) = caller.plugin_handle() {
            guard.handles.insert(slot_id, slot.clone());
        }
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(slot_id);
        }
        Ok(slot_id)
    }

    fn unregister_slot_provider_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        slot_id: u64,
    ) -> Result<bool, String> {
        let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
        let Some(existing) = guard.by_id.get(&slot_id) else {
            return Ok(false);
        };
        if caller.owner_id().is_some() && existing.owner_id != caller.owner_id() {
            return Err(format!(
                "permission denied: ssr slot provider {slot_id} is owned by another plugin"
            ));
        }
        let removed = guard.by_id.remove(&slot_id).expect("slot provider present");
        guard.handles.remove(&slot_id);
        let slot_empty = if let Some(set) = guard.by_slot.get_mut(&removed.slot_name) {
            set.remove(&slot_id);
            set.is_empty()
        } else {
            false
        };
        if slot_empty {
            guard.by_slot.remove(&removed.slot_name);
        }
        if let Some(oid) = removed.owner_id {
            let owner_empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&slot_id);
                set.is_empty()
            } else {
                false
            };
            if owner_empty {
                guard.by_owner.remove(&oid);
            }
        }
        Ok(true)
    }

    /// Removes all `<head>` hooks and layout slot providers owned by `owner_id` in O(1)
    /// amortized time per owned entry, returning the total number of removed registrations.
    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        let mut removed = 0usize;
        {
            let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.remove(&owner_id);
            if let Some(ids) = guard.by_owner.remove(&owner_id) {
                let mut removed_hooks = 0usize;
                for id in ids {
                    guard.handles.remove(&id);
                    if guard.by_id.remove(&id).is_some() {
                        removed_hooks += 1;
                    }
                }
                if removed_hooks > 0 {
                    guard.rebuild_snapshot();
                    removed += removed_hooks;
                }
            }
        }
        {
            let mut guard = self.slots.write().unwrap_or_else(|p| p.into_inner());
            if let Some(ids) = guard.by_owner.remove(&owner_id) {
                for id in ids {
                    guard.handles.remove(&id);
                    if let Some(entry) = guard.by_id.remove(&id) {
                        removed += 1;
                        let empty = if let Some(set) = guard.by_slot.get_mut(&entry.slot_name) {
                            set.remove(&id);
                            set.is_empty()
                        } else {
                            false
                        };
                        if empty {
                            guard.by_slot.remove(&entry.slot_name);
                        }
                    }
                }
            }
        }
        removed
    }
}

/// Creates a pre-wired `ssr` [`WasmRpcService`] bridge backed by [`SsrBridge`].
///
/// Supported methods:
/// - `"render_fragment"`: [`RenderFragmentRequest`] -> [`RenderFragmentResponse`]
/// - `"register_head_hook"`: [`RegisterHeadHookRequest`] -> [`RegisterHeadHookResponse`]
/// - `"unregister_head_hook"`: [`UnregisterHeadHookRequest`] -> [`UnregisterHeadHookResponse`]
/// - `"render_template"`: [`RenderTemplateRequest`] -> [`RenderTemplateResponse`]
/// - `"register_slot_provider"`: [`RegisterSlotProviderRequest`] -> [`RegisterSlotProviderResponse`]
/// - `"unregister_slot_provider"`: [`UnregisterSlotProviderRequest`] -> [`UnregisterSlotProviderResponse`]
#[cfg(feature = "ssr-bridge")]
pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(6);

    {
        let bridge = bridge.clone();
        routes.insert(
            "render_fragment",
            Arc::new(move |_caller, payload| {
                let bridge = bridge.clone();
                Box::pin(async move {
                    let req: RenderFragmentRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let renderer = {
                        let map = bridge.renderers.read().unwrap_or_else(|p| p.into_inner());
                        map.get(&req.fragment).cloned()
                    }
                    .or_else(|| {
                        bridge
                            .default_renderer
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .clone()
                    });
                    let Some(renderer) = renderer else {
                        return Err(format!("unknown SSR fragment \"{}\"", req.fragment));
                    };
                    let resp = renderer(req).await?;
                    encode_postcard(&resp).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "register_head_hook",
            Arc::new(move |caller, payload| {
                let bridge = bridge.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: RegisterHeadHookRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let hook_id = bridge.register_head_hook_for_caller(
                        &caller,
                        req.event_name,
                        req.priority,
                    )?;
                    encode_postcard(&RegisterHeadHookResponse { hook_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "unregister_head_hook",
            Arc::new(move |caller, payload| {
                let bridge = bridge.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: UnregisterHeadHookRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let removed = bridge.unregister_head_hook_for_caller(&caller, req.hook_id)?;
                    encode_postcard(&UnregisterHeadHookResponse { removed })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "render_template",
            Arc::new(move |_caller, payload| {
                let bridge = bridge.clone();
                Box::pin(async move {
                    let req: RenderTemplateRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if req.template_id.trim().is_empty() {
                        return Err("ssr template_id must be non-empty".to_owned());
                    }
                    let renderer = bridge
                        .template_renderer
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    let Some(renderer) = renderer else {
                        return Err("no host template renderer registered on SsrBridge".to_owned());
                    };
                    let resp = renderer(req).await?;
                    if resp.html.len() > bridge.max_output_bytes {
                        return Err(format!(
                            "rendered template exceeds MAX_OUTPUT limit ({} > {} bytes)",
                            resp.html.len(),
                            bridge.max_output_bytes
                        ));
                    }
                    encode_postcard(&resp).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "register_slot_provider",
            Arc::new(move |caller, payload| {
                let bridge = bridge.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: RegisterSlotProviderRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let slot_id = bridge.register_slot_provider_for_caller(
                        &caller,
                        req.slot_name,
                        req.source,
                        req.priority,
                    )?;
                    encode_postcard(&RegisterSlotProviderResponse { slot_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "unregister_slot_provider",
        Arc::new(move |caller, payload| {
            let bridge = bridge.clone();
            let caller = caller.clone();
            Box::pin(async move {
                let req: UnregisterSlotProviderRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let removed = bridge.unregister_slot_provider_for_caller(&caller, req.slot_id)?;
                encode_postcard(&UnregisterSlotProviderResponse { removed })
                    .map_err(|err| err.to_string())
            })
        }),
    );

    build_context_routed_service(SERVICE_SSR, routes)
}

#[cfg(feature = "package-manager-bridge")]
fn package_state_to_info(pkg: &cordis_package_manager::state::PackageState) -> PackageInfo {
    PackageInfo {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        resolution: pkg.resolution.clone(),
        local: pkg.local,
        realpath: pkg.realpath.clone(),
    }
}

/// Creates a read-only `package_manager` [`WasmRpcService`] bridge backed directly by
/// [`cordis_package_manager::PackageManager`] and its cached O(1) [`cordis_package_manager::PackageIndex`].
///
/// Supported methods:
/// - `"get"`: [`GetPackageRequest`] -> [`GetPackageResponse`]
/// - `"list"`: `()` -> [`ListPackagesResponse`]
/// - `"resolve"`: [`ResolvePackageRequest`] -> [`ResolvePackageResponse`]
/// - `"agent"`: `()` -> [`AgentInfoResponse`]
#[cfg(feature = "package-manager-bridge")]
pub fn package_manager_rpc_service(
    pm: Arc<cordis_package_manager::PackageManager>,
) -> WasmRpcService {
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(4);

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "get",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    let req: GetPackageRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let index = pm.package_index().await.map_err(|err| err.to_string())?;
                    let package = index.get_by_name(&req.name).map(package_state_to_info);
                    encode_postcard(&GetPackageResponse { package }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "list",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                    let index = pm.package_index().await.map_err(|err| err.to_string())?;
                    let packages: Vec<PackageInfo> =
                        index.packages().iter().map(package_state_to_info).collect();
                    encode_postcard(&ListPackagesResponse { packages })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "resolve",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    let req: ResolvePackageRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if req.specifier.trim().is_empty() {
                        return Err("package specifier must be non-empty".to_owned());
                    }
                    if req.specifier.contains("..") {
                        return Err(
                            "package specifier must not contain parent traversal".to_owned()
                        );
                    }
                    let index = pm.package_index().await.map_err(|err| err.to_string())?;
                    if let Some(pkg) = index.get_by_name(&req.specifier) {
                        return encode_postcard(&ResolvePackageResponse {
                            resolved_path: Some(pkg.realpath.clone()),
                        })
                        .map_err(|err| err.to_string());
                    }

                    let root = pm.root();
                    let base = match req.from_dir {
                        Some(ref rel) if !rel.is_empty() => {
                            if rel.contains("..") || std::path::Path::new(rel).is_absolute() {
                                return Err(
                                    "from_dir must be a relative path inside the workspace root"
                                        .to_owned(),
                                );
                            }
                            root.join(rel)
                        }
                        _ => root.to_path_buf(),
                    };
                    let candidate = base.join("node_modules").join(&req.specifier);
                    let resolved_path = if tokio::fs::try_exists(&candidate).await.unwrap_or(false)
                    {
                        match tokio::fs::canonicalize(&candidate).await {
                            Ok(canonical) if canonical.starts_with(root) => {
                                Some(canonical.to_string_lossy().into_owned())
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    encode_postcard(&ResolvePackageResponse { resolved_path })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "agent",
        Arc::new(move |payload| {
            let pm = Arc::clone(&pm);
            Box::pin(async move {
                decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                let info = pm.agent().await.map_err(|err| err.to_string())?;
                let resp = AgentInfoResponse {
                    name: info.name.as_str().to_owned(),
                    version: if info.version.is_empty() {
                        None
                    } else {
                        Some(info.version)
                    },
                };
                encode_postcard(&resp).map_err(|err| err.to_string())
            })
        }),
    );

    build_routed_service(SERVICE_PACKAGE_MANAGER, routes)
}

/// Resource quotas enforced per named KV store by [`KvStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvStoreLimits {
    /// Maximum number of keys allowed per named store (default: 10,000).
    pub max_entries_per_store: usize,
    /// Maximum UTF-8 byte length of a single key (default: 1 KiB).
    pub max_key_bytes: usize,
    /// Maximum byte length of a single value (default: 1 MiB).
    pub max_value_bytes: usize,
    /// Maximum aggregate key + value bytes per named store (default: 16 MiB).
    pub max_total_bytes_per_store: usize,
}

impl Default for KvStoreLimits {
    fn default() -> Self {
        Self {
            max_entries_per_store: 10_000,
            max_key_bytes: 1024,
            max_value_bytes: 1024 * 1024,
            max_total_bytes_per_store: 16 * 1024 * 1024,
        }
    }
}

#[derive(Default)]
struct KvBucket {
    entries: HashMap<String, Vec<u8>>,
    total_bytes: usize,
}

/// Thread-safe, O(1) bounded in-memory key-value store with named store isolation and
/// optional binary `postcard` snapshot persistence via `cordis-fs`.
#[derive(Clone)]
pub struct KvStore {
    limits: KvStoreLimits,
    buckets: Arc<RwLock<HashMap<String, KvBucket>>>,
}

impl Default for KvStore {
    fn default() -> Self {
        Self::new()
    }
}

impl KvStore {
    /// Creates an empty [`KvStore`] with [`KvStoreLimits::default()`].
    pub fn new() -> Self {
        Self::with_limits(KvStoreLimits::default())
    }

    /// Creates an empty [`KvStore`] with explicit [`KvStoreLimits`].
    pub fn with_limits(limits: KvStoreLimits) -> Self {
        Self {
            limits,
            buckets: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns the active [`KvStoreLimits`].
    pub fn limits(&self) -> &KvStoreLimits {
        &self.limits
    }

    /// Gets a value by `(store, key)` in O(1) time.
    pub fn get(&self, store: &str, key: &str) -> Option<Vec<u8>> {
        self.buckets
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(store)
            .and_then(|bucket| bucket.entries.get(key))
            .cloned()
    }

    /// Inserts or updates `(store, key) -> value` in O(1) time while enforcing quotas.
    pub fn set(&self, store: &str, key: String, value: Vec<u8>) -> Result<(), String> {
        if store.trim().is_empty() {
            return Err("kv store name must be non-empty".to_owned());
        }
        if key.is_empty() {
            return Err("kv key must be non-empty".to_owned());
        }
        if key.len() > self.limits.max_key_bytes {
            return Err(format!(
                "kv key length ({} bytes) exceeds max_key_bytes ({})",
                key.len(),
                self.limits.max_key_bytes
            ));
        }
        if value.len() > self.limits.max_value_bytes {
            return Err(format!(
                "kv value length ({} bytes) exceeds max_value_bytes ({})",
                value.len(),
                self.limits.max_value_bytes
            ));
        }

        let mut guard = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        let bucket = guard.entry(store.to_owned()).or_default();

        let new_entry_bytes = key.len().saturating_add(value.len());
        if let Some(existing) = bucket.entries.get(&key) {
            let old_entry_bytes = key.len().saturating_add(existing.len());
            let projected_bytes = bucket
                .total_bytes
                .saturating_sub(old_entry_bytes)
                .saturating_add(new_entry_bytes);
            if projected_bytes > self.limits.max_total_bytes_per_store {
                return Err(format!(
                    "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                    self.limits.max_total_bytes_per_store
                ));
            }
            bucket.total_bytes = projected_bytes;
            bucket.entries.insert(key, value);
        } else {
            if bucket.entries.len() >= self.limits.max_entries_per_store {
                return Err(format!(
                    "kv store \"{store}\" entry quota exceeded: max {} entries allowed",
                    self.limits.max_entries_per_store
                ));
            }
            let projected_bytes = bucket.total_bytes.saturating_add(new_entry_bytes);
            if projected_bytes > self.limits.max_total_bytes_per_store {
                return Err(format!(
                    "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                    self.limits.max_total_bytes_per_store
                ));
            }
            bucket.total_bytes = projected_bytes;
            bucket.entries.insert(key, value);
        }
        Ok(())
    }

    /// Deletes `(store, key)` in O(1) time and returns `true` if it existed.
    pub fn delete(&self, store: &str, key: &str) -> bool {
        let mut guard = self.buckets.write().unwrap_or_else(|p| p.into_inner());
        let (removed, empty) = if let Some(bucket) = guard.get_mut(store) {
            if let Some(old_val) = bucket.entries.remove(key) {
                let entry_bytes = key.len().saturating_add(old_val.len());
                bucket.total_bytes = bucket.total_bytes.saturating_sub(entry_bytes);
                (true, bucket.entries.is_empty())
            } else {
                (false, false)
            }
        } else {
            (false, false)
        };
        if empty {
            guard.remove(store);
        }
        removed
    }

    /// Returns `true` if `(store, key)` exists in O(1) time.
    pub fn exists(&self, store: &str, key: &str) -> bool {
        self.buckets
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(store)
            .is_some_and(|bucket| bucket.entries.contains_key(key))
    }

    /// Lists keys in `store` (optionally filtered by `prefix`) in deterministic sorted order.
    pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
        let guard = self.buckets.read().unwrap_or_else(|p| p.into_inner());
        let Some(bucket) = guard.get(store) else {
            return Vec::new();
        };
        let mut keys: Vec<String> = match prefix {
            Some(pfx) if !pfx.is_empty() => bucket
                .entries
                .keys()
                .filter(|k| k.starts_with(pfx))
                .cloned()
                .collect(),
            _ => bucket.entries.keys().cloned().collect(),
        };
        keys.sort();
        keys
    }

    /// Persists all KV buckets as a binary `postcard` snapshot to `url` via `cordis-fs`.
    pub async fn save_snapshot(&self, fs: &cordis_fs::Fs, url: &Url) -> Result<(), String> {
        let snapshot: BTreeMap<String, BTreeMap<String, Vec<u8>>> = {
            let guard = self.buckets.read().unwrap_or_else(|p| p.into_inner());
            guard
                .iter()
                .map(|(store_name, bucket)| {
                    let entries = bucket
                        .entries
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    (store_name.clone(), entries)
                })
                .collect()
        };
        let bytes = encode_postcard(&snapshot).map_err(|err| err.to_string())?;
        let file = fs
            .file(url.clone())
            .map_err(|err| format!("failed to open kv snapshot at {url}: {err}"))?;
        file.write(
            cordis_fs::WriteSource::Bytes(bytes),
            cordis_fs::WriteOptions::default(),
        )
        .await
        .map(|_| ())
        .map_err(|err| format!("failed to persist kv snapshot to {url}: {err}"))
    }

    /// Loads KV buckets from a binary `postcard` snapshot at `url` via `cordis-fs`,
    /// validating every entry against this store's [`KvStoreLimits`].
    pub async fn load_snapshot(&self, fs: &cordis_fs::Fs, url: &Url) -> Result<(), String> {
        let file = fs
            .file(url.clone())
            .map_err(|err| format!("failed to open kv snapshot at {url}: {err}"))?;
        let mut stream = file
            .stream(None)
            .map_err(|err| format!("failed to stream kv snapshot from {url}: {err}"))?;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|err| format!("failed to read kv snapshot from {url}: {err}"))?;
            bytes.extend_from_slice(&chunk);
        }
        let snapshot: BTreeMap<String, BTreeMap<String, Vec<u8>>> =
            decode_postcard(&bytes).map_err(|err| err.to_string())?;

        let mut loaded: HashMap<String, KvBucket> = HashMap::with_capacity(snapshot.len());
        for (store_name, entries) in snapshot {
            if entries.len() > self.limits.max_entries_per_store {
                return Err(format!(
                    "kv snapshot store \"{store_name}\" exceeds max_entries_per_store ({})",
                    self.limits.max_entries_per_store
                ));
            }
            let mut bucket = KvBucket::default();
            for (k, v) in entries {
                if k.len() > self.limits.max_key_bytes || v.len() > self.limits.max_value_bytes {
                    return Err(format!(
                        "kv snapshot entry \"{k}\" in store \"{store_name}\" exceeds key/value limits"
                    ));
                }
                bucket.total_bytes = bucket
                    .total_bytes
                    .saturating_add(k.len())
                    .saturating_add(v.len());
                if bucket.total_bytes > self.limits.max_total_bytes_per_store {
                    return Err(format!(
                        "kv snapshot store \"{store_name}\" exceeds max_total_bytes_per_store ({})",
                        self.limits.max_total_bytes_per_store
                    ));
                }
                bucket.entries.insert(k, v);
            }
            if !bucket.entries.is_empty() {
                loaded.insert(store_name, bucket);
            }
        }

        *self.buckets.write().unwrap_or_else(|p| p.into_inner()) = loaded;
        Ok(())
    }
}

/// Creates a capability-scoped `kv` [`WasmRpcService`] bridge backed by [`KvStore`].
///
/// Enforces each calling plugin's manifest `allowed_kv_stores` grant (deny-by-default)
/// on every operation.
///
/// Supported methods:
/// - `"get"`: [`KvGetRequest`] -> [`KvGetResponse`]
/// - `"set"`: [`KvSetRequest`] -> `()`
/// - `"delete"`: [`KvDeleteRequest`] -> [`KvDeleteResponse`]
/// - `"exists"`: [`KvExistsRequest`] -> [`KvExistsResponse`]
/// - `"list_keys"`: [`KvListKeysRequest`] -> [`KvListKeysResponse`]
pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(5);

    {
        let store = store.clone();
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: KvGetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_kv_store(&req.store)?;
                    let value = store.get(&req.store, &req.key);
                    encode_postcard(&KvGetResponse { value }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "set",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: KvSetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_kv_store(&req.store)?;
                    store.set(&req.store, req.key, req.value)?;
                    encode_postcard(&()).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "delete",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: KvDeleteRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_kv_store(&req.store)?;
                    let deleted = store.delete(&req.store, &req.key);
                    encode_postcard(&KvDeleteResponse { deleted }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let store = store.clone();
        routes.insert(
            "exists",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: KvExistsRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_kv_store(&req.store)?;
                    let exists = store.exists(&req.store, &req.key);
                    encode_postcard(&KvExistsResponse { exists }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "list_keys",
        Arc::new(move |caller, payload| {
            let store = store.clone();
            let caller = caller.clone();
            Box::pin(async move {
                let req: KvListKeysRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                caller.check_kv_store(&req.store)?;
                let keys = store.list_keys(&req.store, None);
                encode_postcard(&KvListKeysResponse { keys }).map_err(|err| err.to_string())
            })
        }),
    );

    build_context_routed_service(SERVICE_KV, routes)
}

/// Optional dynamic variable provider callback invoked by [`VariablesStore`] when a key
/// is not found in static global or per-plugin maps.
pub type VariablesProvider =
    Arc<dyn Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Default)]
struct VariablesStoreInner {
    global: HashMap<String, String>,
    per_plugin: HashMap<String, HashMap<String, String>>,
    provider: Option<VariablesProvider>,
}

/// Thread-safe, O(1) runtime configuration and secrets variable store supporting global
/// variables, per-plugin overrides, and an optional dynamic provider callback.
#[derive(Clone, Default)]
pub struct VariablesStore {
    inner: Arc<RwLock<VariablesStoreInner>>,
}

impl VariablesStore {
    /// Creates an empty [`VariablesStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a global variable value in O(1) time.
    pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .global
            .insert(key.into(), value.into());
    }

    /// Builder-style helper to set a global variable value.
    pub fn with_var(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(key, value);
        self
    }

    /// Sets a per-plugin variable override in O(1) time.
    pub fn set_for_plugin(
        &self,
        plugin_name: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .per_plugin
            .entry(plugin_name.into())
            .or_default()
            .insert(key.into(), value.into());
    }

    /// Builder-style helper to set a per-plugin variable override.
    pub fn with_plugin_var(
        self,
        plugin_name: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.set_for_plugin(plugin_name, key, value);
        self
    }

    /// Attaches a fallback dynamic variable provider callback.
    pub fn with_provider<F>(self, provider: F) -> Self
    where
        F: Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static,
    {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .provider = Some(Arc::new(provider));
        self
    }

    /// Resolves `key` for `plugin_name` in O(1) time (per-plugin override -> global -> provider).
    pub fn get(&self, plugin_name: Option<&str>, key: &str) -> Option<String> {
        let provider = {
            let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
            if let Some(plugin) = plugin_name
                && let Some(val) = guard.per_plugin.get(plugin).and_then(|m| m.get(key))
            {
                return Some(val.clone());
            }
            if let Some(val) = guard.global.get(key) {
                return Some(val.clone());
            }
            guard.provider.clone()
        };
        provider.and_then(|cb| cb(plugin_name, key))
    }

    /// Returns all statically defined variable keys visible to `plugin_name` in sorted order.
    pub fn keys_for_plugin(&self, plugin_name: Option<&str>) -> Vec<String> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let mut keys: HashSet<String> = guard.global.keys().cloned().collect();
        if let Some(plugin) = plugin_name
            && let Some(scoped) = guard.per_plugin.get(plugin)
        {
            keys.extend(scoped.keys().cloned());
        }
        let mut sorted: Vec<String> = keys.into_iter().collect();
        sorted.sort();
        sorted
    }
}

/// Creates a capability-scoped `variables` [`WasmRpcService`] bridge backed by [`VariablesStore`].
///
/// Enforces each calling plugin's manifest `allowed_variables` grant (deny-by-default).
///
/// Supported methods:
/// - `"get"`: [`VariableGetRequest`] -> [`VariableGetResponse`]
/// - `"list_keys"`: `()` -> [`VariableListKeysResponse`]
pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let store = store.clone();
        routes.insert(
            "get",
            Arc::new(move |caller, payload| {
                let store = store.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: VariableGetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    caller.check_variable(&req.key)?;
                    let value = store.get(caller.plugin_name(), &req.key);
                    encode_postcard(&VariableGetResponse { value }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "list_keys",
        Arc::new(move |caller, payload| {
            let store = store.clone();
            let caller = caller.clone();
            Box::pin(async move {
                decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                let keys: Vec<String> = store
                    .keys_for_plugin(caller.plugin_name())
                    .into_iter()
                    .filter(|key| caller.is_variable_allowed(key))
                    .collect();
                encode_postcard(&VariableListKeysResponse { keys }).map_err(|err| err.to_string())
            })
        }),
    );

    build_context_routed_service(SERVICE_VARIABLES, routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_registry_lookup_handles_ascii_case_long_methods_and_bucket_cleanup() {
        let registry = ServerRouteRegistry::new();
        let get_id = registry.register("get", "/api/items", "ev.items");
        let long_method = format!("x-custom-{}", "m".repeat(48));
        let long_id = registry.register(long_method.as_str(), "/api/custom", "ev.custom");

        // Standard ASCII methods match case-insensitively.
        assert_eq!(
            registry.lookup("GET", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert_eq!(
            registry.lookup("get", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert_eq!(
            registry.lookup("GeT", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert!(registry.lookup("POST", "/api/items").is_none());
        assert!(registry.lookup("GET", "/api/other").is_none());

        // Long custom methods (> STACK_METHOD_LEN) fall back cleanly.
        assert_eq!(
            registry
                .lookup(&long_method, "/api/custom")
                .map(|r| r.route_id),
            Some(long_id)
        );
        assert_eq!(
            registry
                .lookup(&long_method.to_ascii_uppercase(), "/api/custom")
                .map(|r| r.route_id),
            Some(long_id)
        );

        // Non-ASCII method bytes do not panic.
        assert!(registry.lookup("café", "/api/items").is_none());

        // Unregistering cleans up empty method buckets.
        assert!(registry.unregister(get_id));
        assert!(registry.lookup("GET", "/api/items").is_none());
        assert!(registry.unregister(long_id));
        assert!(registry.is_empty());
        assert!(
            registry
                .inner
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .by_key
                .is_empty()
        );
    }

    #[cfg(feature = "ssr-bridge")]
    #[tokio::test]
    async fn ssr_bridge_enforces_per_plugin_and_global_head_hook_quotas() {
        use crate::limits::WasmResourceLimits;

        let bridge = SsrBridge::with_limits(2, 3);
        let svc = ssr_rpc_service(bridge.clone());

        let limits = WasmResourceLimits::default();
        let p1 = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits)
            .with_plugin_name("plugin-1");
        let p2 = WasmRpcCallerContext::for_plugin(20, Arc::new(HashSet::new()), &limits)
            .with_plugin_name("plugin-2");

        let reg = |caller: &WasmRpcCallerContext, ev: &str| {
            let svc = svc.clone();
            let caller = caller.clone();
            let req = encode_postcard(&RegisterHeadHookRequest {
                event_name: ev.to_owned(),
                priority: 0,
            })
            .unwrap();
            async move {
                svc.call_with_context(&caller, "register_head_hook", req)
                    .await
                    .map(|b| {
                        decode_postcard::<RegisterHeadHookResponse>(&b)
                            .unwrap()
                            .hook_id
                    })
            }
        };

        let h1 = reg(&p1, "head:1").await.unwrap();
        let _h2 = reg(&p1, "head:2").await.unwrap();
        assert_eq!(bridge.owner_hook_count(10), 2);

        // Per-plugin cap (2) rejects 3rd hook for plugin-1.
        let err = reg(&p1, "head:3").await.unwrap_err();
        assert!(err.contains("max 2 head hooks allowed per plugin"), "{err}");

        // Plugin-2 can register 1 hook (bringing global total to 3).
        let _h3 = reg(&p2, "head:p2:1").await.unwrap();
        assert_eq!(bridge.hook_count(), 3);

        // Global cap (3) rejects plugin-2's 2nd hook.
        let err = reg(&p2, "head:p2:2").await.unwrap_err();
        assert!(err.contains("global max 3 head hooks reached"), "{err}");

        // Unregistering frees slot for plugin-1.
        let unreg_req = encode_postcard(&UnregisterHeadHookRequest { hook_id: h1 }).unwrap();
        let unreg_res = svc
            .call_with_context(&p1, "unregister_head_hook", unreg_req)
            .await
            .unwrap();
        assert!(
            decode_postcard::<UnregisterHeadHookResponse>(&unreg_res)
                .unwrap()
                .removed
        );
        assert_eq!(bridge.owner_hook_count(10), 1);
        assert!(reg(&p1, "head:4").await.is_ok());

        // Owner teardown reclaims all hooks for plugin-1.
        assert_eq!(bridge.unregister_owner(10), 2);
        assert_eq!(bridge.owner_hook_count(10), 0);
        assert_eq!(bridge.hook_count(), 1);
    }

    #[tokio::test]
    async fn wasm_http_policy_blocks_ssrf_ips_schemes_and_enforces_manifest_allowlist() {
        use crate::limits::WasmResourceLimits;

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
    async fn env_rpc_service_intersects_host_and_manifest_allowlists() {
        use crate::limits::WasmResourceLimits;

        let mut values = HashMap::new();
        values.insert("PUBLIC_A".to_owned(), "va".to_owned());
        values.insert("PUBLIC_B".to_owned(), "vb".to_owned());
        values.insert("SECRET_C".to_owned(), "vc".to_owned());

        // Host allows PUBLIC_A and PUBLIC_B, NOT SECRET_C.
        let svc = env_rpc_service_from_map(["PUBLIC_A", "PUBLIC_B"], values);

        // Plugin manifest allows PUBLIC_A and SECRET_C -> intersection is {PUBLIC_A}.
        let mut plugin_env = HashSet::new();
        plugin_env.insert("PUBLIC_A".to_owned());
        plugin_env.insert("SECRET_C".to_owned());
        let caller = WasmRpcCallerContext::for_plugin(
            1,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("env-plugin")
        .with_allowed_env(Arc::new(plugin_env));

        // PUBLIC_A allowed
        let res = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&EnvGetRequest {
                    key: "PUBLIC_A".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            decode_postcard::<EnvGetResponse>(&res).unwrap().value,
            Some("va".to_owned())
        );

        // PUBLIC_B denied by plugin manifest
        let err_b = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&EnvGetRequest {
                    key: "PUBLIC_B".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            err_b.contains("env-plugin") && err_b.contains("allowed_env"),
            "{err_b}"
        );

        // SECRET_C denied by host allowlist
        let err_c = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&EnvGetRequest {
                    key: "SECRET_C".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            err_c.contains("env-plugin") && err_c.contains("allowed_env"),
            "{err_c}"
        );

        // list returns only intersection: ["PUBLIC_A"]
        let list_res = svc
            .call_with_context(&caller, "list", encode_postcard(&()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            decode_postcard::<EnvListResponse>(&list_res).unwrap().keys,
            vec!["PUBLIC_A".to_owned()]
        );
    }

    #[tokio::test]
    async fn kv_rpc_service_enforces_allowlist_quotas_isolation_and_snapshot_persistence() {
        use crate::limits::WasmResourceLimits;

        let kv = KvStore::with_limits(KvStoreLimits {
            max_entries_per_store: 2,
            max_key_bytes: 16,
            max_value_bytes: 32,
            max_total_bytes_per_store: 40,
        });
        let svc = kv_rpc_service(kv.clone());

        let mut stores = HashSet::new();
        stores.insert("default".to_owned());
        let caller = WasmRpcCallerContext::for_plugin(
            1,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("kv-plugin")
        .with_allowed_kv_stores(Arc::new(stores));

        // Denied store rejected with structured message
        let err = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&KvGetRequest {
                    store: "forbidden".to_owned(),
                    key: "k1".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("kv-plugin") && err.contains("allowed_kv_stores"),
            "{err}"
        );

        // Set / Get / Exists / ListKeys / Delete on allowed store
        svc.call_with_context(
            &caller,
            "set",
            encode_postcard(&KvSetRequest {
                store: "default".to_owned(),
                key: "k1".to_owned(),
                value: b"hello".to_vec(),
            })
            .unwrap(),
        )
        .await
        .unwrap();

        let got = decode_postcard::<KvGetResponse>(
            &svc.call_with_context(
                &caller,
                "get",
                encode_postcard(&KvGetRequest {
                    store: "default".to_owned(),
                    key: "k1".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(got.value, Some(b"hello".to_vec()));

        let exists = decode_postcard::<KvExistsResponse>(
            &svc.call_with_context(
                &caller,
                "exists",
                encode_postcard(&KvExistsRequest {
                    store: "default".to_owned(),
                    key: "k1".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(exists.exists);

        // Second entry succeeds; third hits entry quota (max 2)
        kv.set("default", "k2".to_owned(), b"world".to_vec())
            .unwrap();
        let quota_err = kv
            .set("default", "k3".to_owned(), b"!".to_vec())
            .unwrap_err();
        assert!(quota_err.contains("entry quota exceeded"), "{quota_err}");

        // Snapshot round-trip via cordis-fs MemoryFs (binary postcard)
        let fs = cordis_fs::Fs::new();
        let _mount = fs
            .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
            .unwrap();
        let snap_url = Url::parse("memory:///kv-snapshot.bin").unwrap();
        kv.save_snapshot(&fs, &snap_url).await.unwrap();

        let restored = KvStore::with_limits(kv.limits().clone());
        restored.load_snapshot(&fs, &snap_url).await.unwrap();
        assert_eq!(restored.get("default", "k1"), Some(b"hello".to_vec()));
        assert_eq!(restored.get("default", "k2"), Some(b"world".to_vec()));

        let keys = decode_postcard::<KvListKeysResponse>(
            &svc.call_with_context(
                &caller,
                "list_keys",
                encode_postcard(&KvListKeysRequest {
                    store: "default".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(keys.keys, vec!["k1".to_owned(), "k2".to_owned()]);

        let del = decode_postcard::<KvDeleteResponse>(
            &svc.call_with_context(
                &caller,
                "delete",
                encode_postcard(&KvDeleteRequest {
                    store: "default".to_owned(),
                    key: "k1".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(del.deleted);
    }

    #[tokio::test]
    async fn variables_rpc_service_enforces_allowlist_overrides_and_provider() {
        use crate::limits::WasmResourceLimits;

        let vars = VariablesStore::new()
            .with_var("API_URL", "https://global.example.com")
            .with_var("SECRET_TOKEN", "s3cr3t")
            .with_plugin_var("vars-plugin", "API_URL", "https://scoped.example.com")
            .with_provider(|plugin, key| {
                if key == "DYNAMIC" {
                    Some(format!("dyn:{}", plugin.unwrap_or("host")))
                } else {
                    None
                }
            });
        let svc = variables_rpc_service(vars);

        let mut allowed = HashSet::new();
        allowed.insert("API_URL".to_owned());
        allowed.insert("DYNAMIC".to_owned());
        let caller = WasmRpcCallerContext::for_plugin(
            1,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_name("vars-plugin")
        .with_allowed_variables(Arc::new(allowed));

        // Per-plugin override takes precedence over global
        let got = decode_postcard::<VariableGetResponse>(
            &svc.call_with_context(
                &caller,
                "get",
                encode_postcard(&VariableGetRequest {
                    key: "API_URL".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(got.value, Some("https://scoped.example.com".to_owned()));

        // Dynamic provider fallback works
        let dyn_got = decode_postcard::<VariableGetResponse>(
            &svc.call_with_context(
                &caller,
                "get",
                encode_postcard(&VariableGetRequest {
                    key: "DYNAMIC".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(dyn_got.value, Some("dyn:vars-plugin".to_owned()));

        // Denied variable rejected with structured message
        let err = svc
            .call_with_context(
                &caller,
                "get",
                encode_postcard(&VariableGetRequest {
                    key: "SECRET_TOKEN".to_owned(),
                })
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("vars-plugin") && err.contains("allowed_variables"),
            "{err}"
        );

        // list_keys returns only allowlisted static keys
        let list = decode_postcard::<VariableListKeysResponse>(
            &svc.call_with_context(&caller, "list_keys", encode_postcard(&()).unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(list.keys, vec!["API_URL".to_owned()]);
    }

    #[cfg(feature = "ssr-bridge")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ssr_bridge_caches_sorted_snapshot_dispatches_concurrently_and_dedupes() {
        use crate::limits::WasmResourceLimits;
        use crate::loader::{WasmPluginLoader, WasmPluginObserver};
        use crate::signature::WasmTrustPolicy;
        use cordis_core::{FiberOptions, FiberSnapshot, Inject};

        fn escape_wat_bytes(bytes: &[u8]) -> String {
            let mut out = String::with_capacity(bytes.len() * 3);
            for &b in bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\{b:02x}");
            }
            out
        }

        /// Builds a WASM plugin whose `on-event` delegates to `service#call(svc, event_name, payload)`.
        fn head_hook_rpc_plugin_wasm(service_name: &str) -> Vec<u8> {
            let svc_hex = escape_wat_bytes(service_name.as_bytes());
            let svc_len = service_name.len();
            let wat = format!(
                r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))
    (data (i32.const 64) "{svc_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const {svc_len})
        (local.get $ev_ptr) (local.get $ev_len)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
            );
            wat::parse_str(&wat).expect("valid head hook rpc plugin WAT")
        }

        let ctx = Context::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        {
            let barrier = Arc::clone(&barrier);
            ctx.provide_named(
                "head_backend",
                Arc::new(WasmRpcService::new(
                    "head_backend",
                    move |method, payload| {
                        let barrier = Arc::clone(&barrier);
                        let method = method.to_owned();
                        Box::pin(async move {
                            let (path, _title): (String, String) =
                                decode_postcard(&payload).map_err(|e| e.to_string())?;
                            // Both plugins MUST reach this barrier concurrently for the test to pass.
                            barrier.wait().await;
                            let elements = match method.as_str() {
                                "head:low" => vec![
                                    SsrHeadElement::Meta {
                                        name: "description".to_owned(),
                                        content: format!("early:{path}"),
                                    },
                                    SsrHeadElement::Link {
                                        rel: "stylesheet".to_owned(),
                                        href: "/shared.css".to_owned(),
                                    },
                                    SsrHeadElement::Link {
                                        rel: "canonical".to_owned(),
                                        href: "/early".to_owned(),
                                    },
                                ],
                                "head:high" => vec![
                                    SsrHeadElement::Meta {
                                        name: "DESCRIPTION".to_owned(),
                                        content: format!("late:{path}"),
                                    },
                                    SsrHeadElement::Link {
                                        rel: "stylesheet".to_owned(),
                                        href: "/shared.css".to_owned(),
                                    },
                                    SsrHeadElement::Link {
                                        rel: "canonical".to_owned(),
                                        href: "/late".to_owned(),
                                    },
                                    SsrHeadElement::Style("body{margin:0}".to_owned()),
                                ],
                                other => return Err(format!("unexpected hook event {other}")),
                            };
                            encode_postcard(&elements).map_err(|e| e.to_string())
                        })
                    },
                )),
            )
            .unwrap();
        }

        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let wasm_bytes = head_hook_rpc_plugin_wasm("head_backend");
        let compiled_a = loader
            .compile_bytes_async("plugin-a", wasm_bytes.clone())
            .await
            .unwrap();
        let compiled_b = loader
            .compile_bytes_async("plugin-b", wasm_bytes)
            .await
            .unwrap();

        let obs_a = WasmPluginObserver::new();
        let obs_b = WasmPluginObserver::new();
        let comp_a = loader.into_component_with_observer(
            compiled_a,
            Inject::from_names(["head_backend"]),
            Some(obs_a.clone()),
        );
        let comp_b = loader.into_component_with_observer(
            compiled_b,
            Inject::from_names(["head_backend"]),
            Some(obs_b.clone()),
        );

        let fiber_a = ctx
            .components()
            .use_component_with(comp_a, Arc::new(()), FiberOptions::default())
            .unwrap();
        let fiber_b = ctx
            .components()
            .use_component_with(comp_b, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);
        assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

        let bridge = SsrBridge::new();
        let slot_a = WasmPluginHandleSlot::new();
        let slot_b = WasmPluginHandleSlot::new();

        let caller_a = WasmRpcCallerContext::for_plugin(
            101,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_handle(slot_a.clone());
        let caller_b = WasmRpcCallerContext::for_plugin(
            202,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_plugin_handle(slot_b.clone());

        // Register higher priority (20) BEFORE lower priority (5) to verify snapshot sorting.
        let id_high = bridge
            .register_head_hook_for_caller(&caller_b, "head:high".to_owned(), 20)
            .unwrap();
        let id_low = bridge
            .register_head_hook_for_caller(&caller_a, "head:low".to_owned(), 5)
            .unwrap();

        // Populate handles AFTER hook registration (deferred handle resolution).
        slot_a.set(obs_a.latest_handle().unwrap());
        slot_b.set(obs_b.latest_handle().unwrap());

        // Snapshot is cached as the exact same Arc across reads without mutations.
        let snap1 = Arc::clone(&bridge.hooks.read().unwrap().sorted_snapshot);
        let ordered = bridge.hooks();
        let snap2 = Arc::clone(&bridge.hooks.read().unwrap().sorted_snapshot);
        assert!(Arc::ptr_eq(&snap1, &snap2));
        assert_eq!(
            ordered.iter().map(|h| h.hook_id).collect::<Vec<_>>(),
            vec![id_low, id_high]
        );

        // Concurrent dispatch (proven by 2-party barrier) + priority-ordered deduplication.
        let collected = tokio::time::timeout(
            Duration::from_secs(5),
            bridge.collect_head_elements(&cordis_ssr::PageInfo::new("/docs", "Docs")),
        )
        .await
        .expect("head hooks must execute concurrently to pass 2-party barrier");

        assert_eq!(
            collected,
            vec![
                cordis_ssr::HeadElement::Meta {
                    name: "DESCRIPTION".to_owned(),
                    content: "late:/docs".to_owned(),
                },
                cordis_ssr::HeadElement::Link {
                    rel: "stylesheet".to_owned(),
                    href: "/shared.css".to_owned(),
                },
                cordis_ssr::HeadElement::Link {
                    rel: "canonical".to_owned(),
                    href: "/late".to_owned(),
                },
                cordis_ssr::HeadElement::Style("body{margin:0}".to_owned()),
            ]
        );

        // Unregister one hook -> snapshot rebuilt with remaining hook only.
        assert!(
            bridge
                .unregister_head_hook_for_caller(&caller_a, id_low)
                .unwrap()
        );
        let snap3 = Arc::clone(&bridge.hooks.read().unwrap().sorted_snapshot);
        assert!(!Arc::ptr_eq(&snap2, &snap3));
        assert_eq!(
            bridge.hooks().iter().map(|h| h.hook_id).collect::<Vec<_>>(),
            vec![id_high]
        );

        // Owner teardown -> snapshot rebuilt empty.
        assert_eq!(bridge.unregister_owner(202), 1);
        assert!(bridge.hooks().is_empty());
        assert!(bridge.hooks.read().unwrap().sorted_snapshot.is_empty());

        fiber_a.dispose().await.unwrap();
        fiber_b.dispose().await.unwrap();
        assert!(obs_a.drop_tracker().all_dropped());
        assert!(obs_b.drop_tracker().all_dropped());
    }

    #[cfg(feature = "ssr-bridge")]
    #[tokio::test]
    async fn ssr_bridge_render_template_and_slot_providers_enforce_escaping_caps_and_cleanup() {
        use crate::limits::WasmResourceLimits;

        let bridge = SsrBridge::new()
            .with_slot_limits(2, 3)
            .with_max_output_bytes(64)
            .with_template_renderer(|req| {
                Box::pin(async move {
                    let name: String = decode_postcard(&req.props).map_err(|e| e.to_string())?;
                    Ok(RenderTemplateResponse {
                        html: format!(
                            "<p>{}:{}</p>",
                            req.template_id,
                            cordis_ssr::escape_text(&name)
                        ),
                    })
                })
            });
        let svc = ssr_rpc_service(bridge.clone());

        let limits = WasmResourceLimits::default();
        let root_ctx = Context::new();
        let captured_ctx: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured_ctx);
        let plugin1_fiber = root_ctx
            .use_component(
                cordis_core::Component::new(move |ctx: Context| {
                    *captured_clone.lock().unwrap() = Some(ctx);
                    Ok(EffectOutput::None)
                })
                .with_name("plugin-1-fiber"),
            )
            .unwrap();
        plugin1_fiber.await_active().await.unwrap();
        let plugin1_ctx = captured_ctx.lock().unwrap().clone().unwrap();
        let p1 = WasmRpcCallerContext::for_plugin(101, Arc::new(HashSet::new()), &limits)
            .with_plugin_name("plugin-1")
            .with_context(plugin1_ctx);
        let p2 = WasmRpcCallerContext::for_plugin(202, Arc::new(HashSet::new()), &limits)
            .with_plugin_name("plugin-2");

        // 1. render_template RPC over postcard succeeds within MAX_OUTPUT
        let render_req = encode_postcard(&RenderTemplateRequest {
            template_id: "card".to_owned(),
            props: encode_postcard(&"<b>hi</b>").unwrap(),
        })
        .unwrap();
        let render_bytes = svc
            .call_with_context(&p1, "render_template", render_req)
            .await
            .unwrap();
        let render_resp: RenderTemplateResponse = decode_postcard(&render_bytes).unwrap();
        assert_eq!(render_resp.html, "<p>card:&lt;b&gt;hi&lt;/b&gt;</p>");

        // Oversized template output (> 64 bytes) is rejected cleanly.
        let big_req = encode_postcard(&RenderTemplateRequest {
            template_id: "card".to_owned(),
            props: encode_postcard(&"x".repeat(100)).unwrap(),
        })
        .unwrap();
        let big_err = svc
            .call_with_context(&p1, "render_template", big_req)
            .await
            .unwrap_err();
        assert!(big_err.contains("MAX_OUTPUT"), "{big_err}");

        // 2. register_slot_provider enforces escaping, MAX_OUTPUT (including escaped expansion), and quotas
        let reg_slot = |caller: &WasmRpcCallerContext, slot: &str, text: &str, priority: i32| {
            let svc = svc.clone();
            let caller = caller.clone();
            let req = encode_postcard(&RegisterSlotProviderRequest {
                slot_name: slot.to_owned(),
                source: SlotProviderSource::Text(text.to_owned()),
                priority,
            })
            .unwrap();
            async move {
                svc.call_with_context(&caller, "register_slot_provider", req)
                    .await
                    .map(|b| {
                        decode_postcard::<RegisterSlotProviderResponse>(&b)
                            .unwrap()
                            .slot_id
                    })
            }
        };

        // Raw <script> payload is accepted within 64 bytes and escaped on render.
        let s1 = reg_slot(&p1, "sidebar", "<script>x</script>", 10)
            .await
            .unwrap();
        let s2 = reg_slot(&p1, "sidebar", "alpha", 1).await.unwrap();
        assert_eq!(bridge.owner_slot_provider_count(101), 2);

        // Escaped output expansion exceeding 64 bytes (`"<"` -> `"&lt;"`, 20 * 4 = 80 > 64) is rejected.
        let expand_err = reg_slot(&p2, "sidebar", &"<".repeat(20), 0)
            .await
            .unwrap_err();
        assert!(expand_err.contains("MAX_OUTPUT"), "{expand_err}");

        // Per-plugin quota (2) rejects 3rd slot for plugin-1.
        let quota_err = reg_slot(&p1, "footer", "overflow", 0).await.unwrap_err();
        assert!(
            quota_err.contains("max 2 slot providers allowed per plugin"),
            "{quota_err}"
        );

        // Plugin-2 can register 1 slot (reaching global max 3).
        let s3 = reg_slot(&p2, "sidebar", "beta", 5).await.unwrap();
        assert_eq!(bridge.slot_provider_count(), 3);
        let global_err = reg_slot(&p2, "footer", "nope", 0).await.unwrap_err();
        assert!(
            global_err.contains("global max 3 slot providers reached"),
            "{global_err}"
        );

        // render_slot renders in (priority, slot_id) order and escapes untrusted guest markup.
        let rendered_sidebar = bridge.render_slot("sidebar", &[]).await.unwrap();
        assert_eq!(rendered_sidebar, "alphabeta&lt;script&gt;x&lt;/script&gt;");

        // Cross-plugin unregister is denied.
        let deny_req = encode_postcard(&UnregisterSlotProviderRequest { slot_id: s1 }).unwrap();
        let deny_err = svc
            .call_with_context(&p2, "unregister_slot_provider", deny_req)
            .await
            .unwrap_err();
        assert!(deny_err.contains("permission denied"), "{deny_err}");

        // Owner can unregister its own slot.
        let unreg_req = encode_postcard(&UnregisterSlotProviderRequest { slot_id: s2 }).unwrap();
        let unreg_bytes = svc
            .call_with_context(&p1, "unregister_slot_provider", unreg_req)
            .await
            .unwrap();
        assert!(
            decode_postcard::<UnregisterSlotProviderResponse>(&unreg_bytes)
                .unwrap()
                .removed
        );
        assert_eq!(bridge.owner_slot_provider_count(101), 1);

        // Disposing plugin-1's fiber/context triggers ctx.effect -> unregister_owner(101) automatically!
        plugin1_fiber.dispose().await.unwrap();
        assert_eq!(bridge.owner_slot_provider_count(101), 0);
        assert_eq!(bridge.slot_provider_count(), 1);
        assert_eq!(bridge.render_slot("sidebar", &[]).await.unwrap(), "beta");

        // Explicit unregister_owner(202) removes plugin-2's remaining slot in O(1).
        assert_eq!(bridge.unregister_owner(202), 1);
        assert_eq!(bridge.slot_provider_count(), 0);
        assert!(bridge.slot_providers("sidebar").is_empty());
        let _ = s3;
    }

    #[cfg(feature = "template-bridge")]
    #[tokio::test]
    async fn ssr_bridge_with_template_service_renders_compiled_template_over_postcard() {
        let templates = Arc::new(cordis_template::TemplateService::new());
        templates
            .register_template("widgets/greeting.astro", "<div>Hi {props.user}!</div>")
            .expect("register template");

        let bridge = SsrBridge::new().with_template_service(templates);
        let svc = ssr_rpc_service(bridge);

        let mut props = HashMap::new();
        props.insert(
            "user".to_owned(),
            cordis_template::TemplateValue::String("<Ada>".to_owned()),
        );
        let req = encode_postcard(&RenderTemplateRequest {
            template_id: "widgets/greeting.astro".to_owned(),
            props: encode_postcard(&props).unwrap(),
        })
        .unwrap();
        let resp_bytes = svc
            .call_with_context(&WasmRpcCallerContext::host(), "render_template", req)
            .await
            .unwrap();
        let resp: RenderTemplateResponse = decode_postcard(&resp_bytes).unwrap();
        assert_eq!(resp.html, "<div>Hi &lt;Ada&gt;!</div>");
    }
}
