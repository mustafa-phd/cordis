//! Pre-wired binary `postcard` [`crate::host::WasmRpcService`] bridges for core Cordis host services.

pub use crate::kv::{
    DEFAULT_MAX_KV_SNAPSHOT_BYTES, DEFAULT_MAX_KV_STORES, KV_SNAPSHOT_ENVELOPE_VERSION,
    KV_SNAPSHOT_SIGNATURE_CONTEXT, KvSnapshotEnvelope, KvSnapshotPolicy, KvSnapshotVerifier,
    KvStore, KvStoreLimits, kv_rpc_service,
};
#[doc(hidden)]
pub use crate::kv::{KvBucket, KvEntry, decode_bounded_snapshot};

#[cfg(feature = "ssr-bridge")]
pub use crate::ssr::{
    DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS, DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS,
    DEFAULT_MAX_HEAD_BYTES_PER_HOOK, DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN, DEFAULT_MAX_TOTAL_HEAD_BYTES, RegisteredHeadHook,
    RegisteredSlotProvider, SsrBridge, SsrFragmentRenderer, SsrTemplateRenderer,
    sanitize_guest_output, ssr_rpc_service,
};
#[cfg(feature = "template-bridge")]
pub use crate::ssr::{
    DEFAULT_MAX_TEMPLATE_CONFIG_BYTES, DEFAULT_MAX_TEMPLATE_CONFIG_NODES,
    MAX_TEMPLATE_CONFIG_DEPTH, config_entries_to_template_map,
    config_entries_to_template_map_bounded,
};
#[cfg(feature = "ssr-bridge")]
#[doc(hidden)]
pub use crate::ssr::{SlotSnapshotEntry, SlotSnapshotSource};

use crate::abi::{
    CancelTimerRequest, CancelTimerResponse, ConflictPolicy, EnvGetRequest, EnvGetResponse,
    EnvListResponse, GetNamedTimerResponse, HttpRequestEnvelope, HttpResponseEnvelope,
    HttpRpcRequest, HttpRpcResponse, ListNamedTimersResponse, LogRpcLevel, LogRpcRequest,
    NamedTimerInfo, NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse,
    RegisterRouteRequest, RegisterRouteResponse, ResumeNamedTimerResponse, SERVICE_ENV,
    SERVICE_HTTP, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER, SERVICE_VARIABLES,
    ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
    UnregisterRouteRequest, UnregisterRouteResponse, VariableGetRequest, VariableGetResponse,
    VariableListKeysResponse, WasmEventEnvelope, decode_postcard, encode_postcard,
};
use crate::error::WasmHostError;
use crate::host::{
    OutboundHostMatcher, WasmEvent, WasmRpcCallerContext, WasmRpcOutput, WasmRpcService,
    format_capability_denial_with_source,
};
use crate::limits::{DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS, DEFAULT_MAX_GLOBAL_ROUTES};
use crate::loader::WasmPluginHandle;
use cordis_core::lock::{read, write};
use cordis_core::{AbortSubscription, Context, EffectOutput, Scoped};
use cordis_http::ssrf::{
    DnsCacheConfig, SsrfDnsCache, SsrfError, is_blocked_hostname, is_blocked_ip,
};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use cordis_timer::{
    CronSchedule, NamedTimerInfo as HostNamedTimerInfo, NamedTimerKind as HostNamedTimerKind,
    TimerHandle, TimerService,
};
#[cfg(feature = "http-bridge")]
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use url::{Host, Url};

// ---------------------------------------------------------------------------
// Shared RPC Routing Helpers
// ---------------------------------------------------------------------------

#[cfg(feature = "ssr-bridge")]
pub(crate) type ContextMethodFn = Arc<
    dyn Fn(Arc<WasmRpcCallerContext>, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

pub(crate) type SyncContextMethodFn =
    Arc<dyn Fn(&WasmRpcCallerContext, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>;

#[cfg(feature = "ssr-bridge")]
pub(crate) enum MixedContextRoute {
    Sync(SyncContextMethodFn),
    Async(ContextMethodFn),
}

fn unknown_method_error(service_name: &'static str, method: &str) -> String {
    format!("unknown method \"{method}\" on service \"{service_name}\"")
}

fn rpc_sync<Req: DeserializeOwned, Resp: Serialize>(
    payload: &[u8],
    f: impl FnOnce(Req) -> Result<Resp, String>,
) -> Result<Vec<u8>, String> {
    let req: Req = decode_postcard(payload).map_err(|e| e.to_string())?;
    encode_postcard(&f(req)?).map_err(|e| e.to_string())
}

pub(crate) fn sync_route<Req, Resp, F>(handler: F) -> SyncContextMethodFn
where
    Req: DeserializeOwned,
    Resp: Serialize,
    F: Fn(&WasmRpcCallerContext, Req) -> Result<Resp, String> + Send + Sync + 'static,
{
    Arc::new(move |caller, payload| rpc_sync(&payload, |req| handler(caller, req)))
}

#[cfg(feature = "ssr-bridge")]
pub(crate) fn async_ctx_route<Req, Resp, F, Fut>(handler: F) -> ContextMethodFn
where
    Req: DeserializeOwned + Send + 'static,
    Resp: Serialize + Send + 'static,
    F: Fn(Arc<WasmRpcCallerContext>, Req) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Resp, String>> + Send + 'static,
{
    let handler = Arc::new(handler);
    Arc::new(move |caller, payload| {
        let handler = Arc::clone(&handler);
        Box::pin(async move {
            let req: Req = decode_postcard(&payload).map_err(|e| e.to_string())?;
            let resp = handler(caller, req).await?;
            encode_postcard(&resp).map_err(|e| e.to_string())
        })
    })
}

pub(crate) fn build_sync_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, SyncContextMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_sync_with_context(service_name, move |caller, method, payload| match routes
        .get(method)
    {
        Some(func) => func(caller, payload),
        None => Err(unknown_method_error(service_name, method)),
    })
}

#[cfg(feature = "ssr-bridge")]
pub(crate) fn build_mixed_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, MixedContextRoute>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_dispatch(service_name, move |caller, method, payload| {
        match routes.get(method) {
            Some(MixedContextRoute::Sync(func)) => {
                WasmRpcOutput::Ready(func(caller.as_ref(), payload))
            }
            Some(MixedContextRoute::Async(func)) => {
                WasmRpcOutput::Future(func(caller.to_arc(), payload))
            }
            None => WasmRpcOutput::Ready(Err(unknown_method_error(service_name, method))),
        }
    })
}

// ---------------------------------------------------------------------------
// Outbound HTTP SSRF Policy & Bridge
// ---------------------------------------------------------------------------

pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 256;
pub const DEFAULT_MAX_HTTP_REDIRECTS: usize = 5;

struct PolicyDnsCache {
    ttl: Duration,
    max_entries: usize,
    inner: SsrfDnsCache,
}

impl std::fmt::Debug for PolicyDnsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyDnsCache")
            .field("ttl", &self.ttl)
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

impl PolicyDnsCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries,
            inner: SsrfDnsCache::with_config(DnsCacheConfig {
                capacity: max_entries,
                ttl,
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WasmHttpPolicy {
    pub allow_private_ips: bool,
    pub allow_loopback: bool,
    pub allowed_schemes: HashSet<String>,
    pub max_redirects: usize,
    pub allowed_hosts: Option<OutboundHostMatcher>,
    pub dns_cache_ttl: Duration,
    pub dns_cache_max_entries: usize,
    dns_cache: Arc<RwLock<PolicyDnsCache>>,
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
            dns_cache: Arc::new(RwLock::new(PolicyDnsCache::new(
                DEFAULT_DNS_CACHE_TTL,
                DEFAULT_DNS_CACHE_MAX_ENTRIES,
            ))),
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
    pub fn with_allowed_schemes(
        mut self,
        schemes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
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
        self.dns_cache = Arc::new(RwLock::new(PolicyDnsCache::new(
            ttl,
            self.dns_cache_max_entries,
        )));
        self
    }
    pub fn with_dns_cache_max_entries(mut self, max_entries: usize) -> Self {
        self.dns_cache_max_entries = max_entries;
        self.dns_cache = Arc::new(RwLock::new(PolicyDnsCache::new(
            self.dns_cache_ttl,
            max_entries,
        )));
        self
    }

    fn current_dns_cache(&self) -> SsrfDnsCache {
        let g = read(&self.dns_cache);
        if g.ttl == self.dns_cache_ttl && g.max_entries == self.dns_cache_max_entries {
            return g.inner.clone();
        }
        drop(g);
        let mut w = write(&self.dns_cache);
        if w.ttl != self.dns_cache_ttl || w.max_entries != self.dns_cache_max_entries {
            *w = PolicyDnsCache::new(self.dns_cache_ttl, self.dns_cache_max_entries);
        }
        w.inner.clone()
    }

    #[doc(hidden)]
    pub fn dns_cache(&self) -> SsrfDnsCache {
        self.current_dns_cache()
    }

    pub fn check_ip(&self, ip: IpAddr) -> Result<(), String> {
        if let Some(kind) = classify_always_forbidden_ip(ip, self.allow_loopback) {
            return Err(format!(
                "ssrf protection denied outbound request to {kind} IP address {ip}"
            ));
        }
        if !self.allow_private_ips && is_blocked_ip(ip, self.allow_loopback) {
            return Err(format!(
                "ssrf protection denied outbound request to private IP address {ip}"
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
            .map(|(u, _)| u)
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
        if let Some(ref m) = self.allowed_hosts
            && !m.is_allowed(&parsed)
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
                if !self.allow_loopback && is_blocked_hostname(domain) {
                    return Err(format!(
                        "ssrf protection denied outbound request to loopback host \"{domain}\""
                    ));
                }
                if !self.allow_private_ips
                    && !self.dns_cache_ttl.is_zero()
                    && self.dns_cache_max_entries > 0
                {
                    Arc::from(
                        self.current_dns_cache()
                            .resolve_host_port_with_loopback(domain, port, self.allow_loopback)
                            .await
                            .map_err(|e| match e {
                                SsrfError::BlockedHostname { .. } => format!(
                                    "ssrf protection denied outbound request to loopback host \"{domain}\""
                                ),
                                SsrfError::BlockedIp { ip, .. } => format!(
                                    "ssrf protection denied outbound request to forbidden IP address {ip}"
                                ),
                                other => {
                                    format!("failed to resolve outbound host \"{domain}\": {other}")
                                }
                            })?,
                    )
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
                    Arc::from(resolved)
                }
            }
        };
        Ok((parsed, validated))
    }
}

#[inline]
fn ipv4_from_u16_pair(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

fn classify_always_forbidden_v4(ip: Ipv4Addr, allow_loopback: bool) -> Option<&'static str> {
    if ip.is_unspecified() || ip.octets()[0] == 0 {
        Some("unspecified")
    } else if ip.is_loopback() {
        (!allow_loopback).then_some("loopback")
    } else if ip.is_multicast() {
        Some("multicast")
    } else if ip.is_broadcast() {
        Some("broadcast")
    } else {
        None
    }
}

fn classify_always_forbidden_ip(ip: IpAddr, allow_loopback: bool) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => classify_always_forbidden_v4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_always_forbidden_v4(v4, allow_loopback);
            }
            if v6.is_unspecified() {
                return Some("unspecified");
            }
            if v6.is_loopback() {
                return (!allow_loopback).then_some("loopback");
            }
            if v6.is_multicast() {
                return Some("multicast");
            }
            let s = v6.segments();
            if s[0..6] == [0; 6] || (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4]) {
                return classify_always_forbidden_v4(
                    ipv4_from_u16_pair(s[6], s[7]),
                    allow_loopback,
                );
            }
            if s[0] == 0x0100 && s[1..4] == [0; 3] {
                return Some("discard");
            }
            if s[0] == 0x2002 {
                return classify_always_forbidden_v4(
                    ipv4_from_u16_pair(s[1], s[2]),
                    allow_loopback,
                );
            }
            if s[0] == 0x2001 && s[1] == 0x0000 {
                return classify_always_forbidden_v4(
                    ipv4_from_u16_pair(!s[6], !s[7]),
                    allow_loopback,
                );
            }
            None
        }
    }
}

pub type HttpRpcExecutor = Arc<
    dyn Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
>;

pub fn http_rpc_service<F>(executor: F) -> WasmRpcService
where
    F: Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
{
    let executor: HttpRpcExecutor = Arc::new(executor);
    let e1 = Arc::clone(&executor);
    WasmRpcService::new_dispatch(SERVICE_HTTP, move |_caller, method, payload| match method {
        "request" => {
            let e = Arc::clone(&e1);
            WasmRpcOutput::Future(Box::pin(async move {
                let req: HttpRpcRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
                encode_postcard(&e(req).await?).map_err(|e| e.to_string())
            }))
        }
        _ => WasmRpcOutput::Ready(Err(unknown_method_error(SERVICE_HTTP, method))),
    })
    .with_typed_http(move |_caller, req| executor(req))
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
                if !matches!(
                    name.to_ascii_lowercase().as_str(),
                    "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "proxy-connection"
                        | "keep-alive"
                        | "upgrade"
                        | "host"
                ) {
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

#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service(http: Arc<cordis_http::Http>) -> WasmRpcService {
    http_client_rpc_service_with_policy(http, WasmHttpPolicy::default())
}

#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service_with_policy(
    http: Arc<cordis_http::Http>,
    policy: WasmHttpPolicy,
) -> WasmRpcService {
    let policy = Arc::new(policy);
    let (h1, p1) = (Arc::clone(&http), Arc::clone(&policy));
    WasmRpcService::new_dispatch(SERVICE_HTTP, move |caller, method, payload| match method {
        "request" => {
            let (h, p, c) = (Arc::clone(&h1), Arc::clone(&p1), caller.to_arc());
            WasmRpcOutput::Future(Box::pin(async move {
                let req: HttpRpcRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
                let resp = execute_http_client_request(h, p, c, req).await?;
                encode_postcard(&resp).map_err(|e| e.to_string())
            }))
        }
        _ => WasmRpcOutput::Ready(Err(unknown_method_error(SERVICE_HTTP, method))),
    })
    .with_typed_http(move |caller, req| {
        execute_http_client_request(Arc::clone(&http), Arc::clone(&policy), caller, req)
    })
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

// ---------------------------------------------------------------------------
// Env & Logger Bridges
// ---------------------------------------------------------------------------

pub fn env_rpc_service<I, S, F>(allowlist: I, lookup: F) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    let allowed: Arc<HashSet<String>> = Arc::new(allowlist.into_iter().map(Into::into).collect());
    let lookup = Arc::new(lookup);
    let get_env = {
        let (allowed, lookup) = (Arc::clone(&allowed), Arc::clone(&lookup));
        Arc::new(
            move |caller: &WasmRpcCallerContext, key: &str| -> Result<Option<String>, String> {
                caller.check_env_key(key)?;
                if !allowed.contains(key) {
                    return Err(format_capability_denial_with_source(
                        caller.plugin_name(),
                        "env key",
                        key,
                        "allowed_env",
                        caller.capability_source(),
                    ));
                }
                Ok(lookup(key))
            },
        )
    };
    let list_env = {
        let allowed = Arc::clone(&allowed);
        Arc::new(
            move |caller: &WasmRpcCallerContext| -> Result<Vec<String>, String> {
                let mut keys: Vec<String> = allowed
                    .iter()
                    .filter(|k| caller.is_env_key_allowed(k))
                    .cloned()
                    .collect();
                keys.sort();
                Ok(keys)
            },
        )
    };
    let (g1, l1) = (Arc::clone(&get_env), Arc::clone(&list_env));
    WasmRpcService::new_sync_with_context(SERVICE_ENV, move |c, method, payload| match method {
        "get" => rpc_sync(&payload, |req: EnvGetRequest| {
            Ok(EnvGetResponse {
                value: g1(c, &req.key)?,
            })
        }),
        "list" => rpc_sync(&payload, |(): ()| Ok(EnvListResponse { keys: l1(c)? })),
        _ => Err(unknown_method_error(SERVICE_ENV, method)),
    })
    .with_typed_env(move |c, key| get_env(c, key), move |c| list_env(c))
}

pub fn env_rpc_service_from_map(
    allowlist: impl IntoIterator<Item = impl Into<String>>,
    values: HashMap<String, String>,
) -> WasmRpcService {
    env_rpc_service(allowlist, move |key| values.get(key).cloned())
}

pub fn env_rpc_service_process(
    allowlist: impl IntoIterator<Item = impl Into<String>>,
) -> WasmRpcService {
    env_rpc_service(allowlist, |key| std::env::var(key).ok())
}

fn attribute_log_entry(caller: &WasmRpcCallerContext, mut entry: LogRpcRequest) -> LogRpcRequest {
    if !caller.is_host()
        && let Some(plugin_name) = caller.plugin_name()
    {
        let guest_target = std::mem::replace(&mut entry.target, plugin_name.to_owned());
        entry
            .fields
            .retain(|(k, _)| k != "plugin" && k != "guest_target");
        if !guest_target.is_empty() {
            entry.fields.push(("guest_target".to_owned(), guest_target));
        }
        entry
            .fields
            .push(("plugin".to_owned(), plugin_name.to_owned()));
    }
    entry
}

pub fn logger_rpc_service_with_sink(
    sink: impl Fn(LogRpcRequest) + Send + Sync + 'static,
) -> WasmRpcService {
    let log_entry = Arc::new(move |caller: &WasmRpcCallerContext, entry: LogRpcRequest| {
        sink(attribute_log_entry(caller, entry));
    });
    let l1 = Arc::clone(&log_entry);
    WasmRpcService::new_sync_with_context(SERVICE_LOGGER, move |c, method, payload| match method {
        "log" => rpc_sync(&payload, |entry: LogRpcRequest| {
            l1(c, entry);
            Ok(())
        }),
        _ => Err(unknown_method_error(SERVICE_LOGGER, method)),
    })
    .with_typed_logger(move |c, entry| log_entry(c, entry))
}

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

// ---------------------------------------------------------------------------
// Variables Bridge (with env prefix loading & secret redaction)
// ---------------------------------------------------------------------------

pub const DEFAULT_VARIABLES_ENV_PREFIX: &str = "CORDIS_VAR_";

pub type VariablesProvider =
    Arc<dyn Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static>;

#[derive(Default)]
struct VariablesStoreInner {
    global: HashMap<String, String>,
    global_sorted_keys: BTreeSet<String>,
    per_plugin: HashMap<String, HashMap<String, String>>,
    secret_keys: HashSet<String>,
    provider: Option<VariablesProvider>,
}

#[derive(Clone, Default)]
pub struct VariablesStore {
    inner: Arc<RwLock<VariablesStoreInner>>,
}

impl std::fmt::Debug for VariablesStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = read(&self.inner);
        fn redact<'a>(secrets: &HashSet<String>, k: &str, v: &'a str) -> &'a str {
            if secrets.contains(k) { "[REDACTED]" } else { v }
        }
        let global: BTreeMap<&str, &str> = g
            .global
            .iter()
            .map(|(k, v)| (k.as_str(), redact(&g.secret_keys, k, v.as_str())))
            .collect();
        let per_plugin: BTreeMap<&str, BTreeMap<&str, &str>> = g
            .per_plugin
            .iter()
            .map(|(p, vars)| {
                (
                    p.as_str(),
                    vars.iter()
                        .map(|(k, v)| (k.as_str(), redact(&g.secret_keys, k, v.as_str())))
                        .collect(),
                )
            })
            .collect();
        f.debug_struct("VariablesStore")
            .field("global", &global)
            .field("per_plugin", &per_plugin)
            .field("secret_keys_count", &g.secret_keys.len())
            .field("has_provider", &g.provider.is_some())
            .finish()
    }
}

impl VariablesStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_iter_env_prefix<I, K, V>(prefix: &str, iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: Into<String>,
    {
        let store = Self::new();
        for (raw_key, value) in iter {
            if let Some(stripped) = raw_key.as_ref().strip_prefix(prefix)
                && !stripped.is_empty()
            {
                store.set(stripped.to_ascii_lowercase(), value);
            }
        }
        store
    }

    pub fn load_env_prefix(&self, prefix: &str) -> usize {
        let mut loaded = 0usize;
        for (raw_key, value) in std::env::vars() {
            if let Some(stripped) = raw_key.strip_prefix(prefix)
                && !stripped.is_empty()
            {
                self.set(stripped.to_ascii_lowercase(), value);
                loaded += 1;
            }
        }
        loaded
    }

    pub fn from_env_prefix(prefix: &str) -> Self {
        Self::from_iter_env_prefix(prefix, std::env::vars())
    }

    pub fn from_env() -> Self {
        Self::from_env_prefix(DEFAULT_VARIABLES_ENV_PREFIX)
    }

    pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
        let mut g = write(&self.inner);
        let inner = &mut *g;
        match inner.global.entry(key.into()) {
            Entry::Occupied(mut o) => *o.get_mut() = value.into(),
            Entry::Vacant(v) => {
                inner.global_sorted_keys.insert(v.key().clone());
                v.insert(value.into());
            }
        }
    }

    pub fn with_var(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(key, value);
        self
    }

    pub fn mark_secret(&self, key: impl Into<String>) {
        write(&self.inner).secret_keys.insert(key.into());
    }

    pub fn set_secret(&self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        self.mark_secret(key.clone());
        self.set(key, value);
    }

    pub fn with_secret(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.set_secret(key, value);
        self
    }

    pub fn is_secret(&self, key: &str) -> bool {
        read(&self.inner).secret_keys.contains(key)
    }

    pub fn redacted_snapshot(&self, plugin_name: Option<&str>) -> BTreeMap<String, String> {
        let g = read(&self.inner);
        let redact = |k: &String, v: &String| {
            if g.secret_keys.contains(k) {
                "[REDACTED]".to_owned()
            } else {
                v.clone()
            }
        };
        let mut out: BTreeMap<String, String> = g
            .global
            .iter()
            .map(|(k, v)| (k.clone(), redact(k, v)))
            .collect();
        if let Some(scoped) = plugin_name.and_then(|p| g.per_plugin.get(p)) {
            for (k, v) in scoped {
                out.insert(k.clone(), redact(k, v));
            }
        }
        out
    }

    pub fn set_for_plugin(
        &self,
        plugin_name: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) {
        write(&self.inner)
            .per_plugin
            .entry(plugin_name.into())
            .or_default()
            .insert(key.into(), value.into());
    }

    pub fn with_plugin_var(
        self,
        plugin_name: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.set_for_plugin(plugin_name, key, value);
        self
    }

    pub fn with_provider(
        self,
        provider: impl Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        write(&self.inner).provider = Some(Arc::new(provider));
        self
    }

    pub fn get(&self, plugin_name: Option<&str>, key: &str) -> Option<String> {
        let provider = {
            let g = read(&self.inner);
            if let Some(val) = plugin_name
                .and_then(|p| g.per_plugin.get(p))
                .and_then(|m| m.get(key))
            {
                return Some(val.clone());
            }
            if let Some(val) = g.global.get(key) {
                return Some(val.clone());
            }
            g.provider.clone()
        };
        provider.and_then(|cb| cb(plugin_name, key))
    }

    pub fn keys_for_plugin(&self, plugin_name: Option<&str>) -> Vec<String> {
        let g = read(&self.inner);
        let Some(scoped) = plugin_name
            .and_then(|p| g.per_plugin.get(p))
            .filter(|m| !m.is_empty())
        else {
            return g.global_sorted_keys.iter().cloned().collect();
        };
        let mut keys: Vec<String> = g.global_sorted_keys.iter().cloned().collect();
        let mut added = false;
        for key in scoped.keys() {
            if !g.global.contains_key(key) {
                keys.push(key.clone());
                added = true;
            }
        }
        if added {
            keys.sort();
        }
        keys
    }

    pub fn keys_for_plugin_allowed(
        &self,
        plugin_name: Option<&str>,
        allowed: &HashSet<String>,
    ) -> Vec<String> {
        if allowed.is_empty() {
            return Vec::new();
        }
        let g = read(&self.inner);
        let scoped = plugin_name.and_then(|p| g.per_plugin.get(p));
        let mut matched: Vec<String> = if allowed.len()
            <= g.global
                .len()
                .saturating_add(scoped.map_or(0, HashMap::len))
        {
            allowed
                .iter()
                .filter(|k| scoped.is_some_and(|m| m.contains_key(*k)) || g.global.contains_key(*k))
                .cloned()
                .collect()
        } else {
            let mut out: Vec<String> = g
                .global_sorted_keys
                .iter()
                .filter(|k| allowed.contains(*k))
                .cloned()
                .collect();
            if let Some(scoped) = scoped {
                for k in scoped.keys() {
                    if !g.global.contains_key(k) && allowed.contains(k) {
                        out.push(k.clone());
                    }
                }
            }
            out
        };
        matched.sort();
        matched
    }
}

pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
    let s1 = store.clone();
    WasmRpcService::new_sync_with_context(SERVICE_VARIABLES, move |caller, method, payload| {
        match method {
            "get" => rpc_sync(&payload, |req: VariableGetRequest| {
                caller.check_variable(&req.key)?;
                Ok(VariableGetResponse {
                    value: s1.get(caller.plugin_name(), &req.key),
                })
            }),
            "list_keys" => rpc_sync(&payload, |(): ()| {
                let keys = match caller.allowed_variables() {
                    Some(allowed) => s1.keys_for_plugin_allowed(caller.plugin_name(), allowed),
                    None => s1.keys_for_plugin(caller.plugin_name()),
                };
                Ok(VariableListKeysResponse { keys })
            }),
            _ => Err(unknown_method_error(SERVICE_VARIABLES, method)),
        }
    })
    .with_typed_variables(store)
}

// ---------------------------------------------------------------------------
// Package Manager Bridge
// ---------------------------------------------------------------------------

#[cfg(feature = "package-manager-bridge")]
mod pm_bridge {
    use super::unknown_method_error;
    use crate::abi::{
        AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse,
        PackageInfo, ResolvePackageRequest, ResolvePackageResponse, SERVICE_PACKAGE_MANAGER,
        decode_postcard, encode_postcard,
    };
    use crate::host::{WasmRpcOutput, WasmRpcService};
    use std::path::{Component, Path, PathBuf};
    use std::sync::Arc;

    fn validate_normal_relative_path(raw: &str, label: &str) -> Result<(), String> {
        if raw.trim().is_empty() {
            return Err(format!("{label} must be non-empty"));
        }
        if raw.bytes().any(|b| b == 0) {
            return Err(format!("{label} must not contain NUL bytes"));
        }
        if raw.starts_with('/') || raw.starts_with('\\') {
            return Err(format!("{label} must be a relative path"));
        }
        let mut has_normal = false;
        for c in Path::new(raw).components() {
            match c {
                Component::Normal(_) => has_normal = true,
                Component::ParentDir => {
                    return Err(format!("{label} must not contain parent traversal"));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(format!("{label} must be a relative path"));
                }
                Component::CurDir => {
                    return Err(format!("{label} must contain only normal path components"));
                }
            }
        }
        has_normal
            .then_some(())
            .ok_or_else(|| format!("{label} must be non-empty"))
    }

    fn normalize_virtual_rel_path(path: &Path) -> String {
        path.components()
            .filter_map(|c| match c {
                Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    fn confine_package_path(
        raw: &str,
        raw_root: &Path,
        canonical_root: &Path,
        pkg_name: &str,
    ) -> String {
        let p = Path::new(raw);
        for root in [canonical_root, raw_root] {
            if let Ok(rel) = p.strip_prefix(root) {
                let norm = normalize_virtual_rel_path(rel);
                if !norm.is_empty() {
                    return norm;
                }
            }
        }
        if !p.is_absolute() && validate_normal_relative_path(raw, "path").is_ok() {
            let norm = normalize_virtual_rel_path(p);
            if !norm.is_empty() {
                return norm;
            }
        }
        format!("packages/{pkg_name}")
    }

    fn to_info(
        pkg: &cordis_package_manager::state::PackageState,
        raw_root: &Path,
        canonical_root: &Path,
    ) -> PackageInfo {
        PackageInfo {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            resolution: pkg.resolution.clone(),
            local: pkg.local,
            realpath: confine_package_path(&pkg.realpath, raw_root, canonical_root, &pkg.name),
        }
    }

    async fn canonical_pm_root(pm: &cordis_package_manager::PackageManager) -> PathBuf {
        let root = pm.root();
        tokio::fs::canonicalize(root)
            .await
            .unwrap_or_else(|_| root.to_path_buf())
    }

    async fn pm_get(
        pm: Arc<cordis_package_manager::PackageManager>,
        name: String,
    ) -> Result<Option<PackageInfo>, String> {
        let index = pm.package_index().await.map_err(|e| e.to_string())?;
        let canon = canonical_pm_root(&pm).await;
        Ok(index
            .get_by_name(&name)
            .map(|p| to_info(p, pm.root(), &canon)))
    }

    async fn pm_list(
        pm: Arc<cordis_package_manager::PackageManager>,
    ) -> Result<Vec<PackageInfo>, String> {
        let index = pm.package_index().await.map_err(|e| e.to_string())?;
        let canon = canonical_pm_root(&pm).await;
        Ok(index
            .packages()
            .iter()
            .map(|p| to_info(p, pm.root(), &canon))
            .collect())
    }

    async fn pm_resolve(
        pm: Arc<cordis_package_manager::PackageManager>,
        specifier: String,
        from_dir: Option<String>,
    ) -> Result<Option<String>, String> {
        validate_normal_relative_path(&specifier, "package specifier")?;
        let canon = canonical_pm_root(&pm).await;
        let index = pm.package_index().await.map_err(|e| e.to_string())?;
        if let Some(pkg) = index.get_by_name(&specifier) {
            return Ok(Some(confine_package_path(
                &pkg.realpath,
                pm.root(),
                &canon,
                &pkg.name,
            )));
        }
        let root = pm.root();
        let base = match from_dir.as_deref() {
            Some(rel) if !rel.is_empty() => {
                validate_normal_relative_path(rel, "from_dir")?;
                root.join(rel)
            }
            _ => root.to_path_buf(),
        };
        let candidate = base.join(&specifier);
        if !tokio::fs::try_exists(&candidate).await.unwrap_or(false) {
            return Ok(None);
        }
        Ok(match tokio::fs::canonicalize(&candidate).await {
            Ok(c) if c.starts_with(&canon) => c
                .strip_prefix(&canon)
                .ok()
                .map(normalize_virtual_rel_path)
                .filter(|rel| !rel.is_empty()),
            _ => None,
        })
    }

    async fn pm_agent(
        pm: Arc<cordis_package_manager::PackageManager>,
    ) -> Result<AgentInfoResponse, String> {
        let info = pm.agent().await.map_err(|e| e.to_string())?;
        Ok(AgentInfoResponse {
            name: info.name.as_str().to_owned(),
            version: (!info.version.is_empty()).then_some(info.version),
        })
    }

    pub fn package_manager_rpc_service(
        pm: Arc<cordis_package_manager::PackageManager>,
    ) -> WasmRpcService {
        let pm_rpc = Arc::clone(&pm);
        let svc =
            WasmRpcService::new_dispatch(SERVICE_PACKAGE_MANAGER, move |_c, method, payload| {
                let pm = Arc::clone(&pm_rpc);
                match method {
                    "get" => WasmRpcOutput::Future(Box::pin(async move {
                        let req: GetPackageRequest =
                            decode_postcard(&payload).map_err(|e| e.to_string())?;
                        encode_postcard(&GetPackageResponse {
                            package: pm_get(pm, req.name).await?,
                        })
                        .map_err(|e| e.to_string())
                    })),
                    "list" => WasmRpcOutput::Future(Box::pin(async move {
                        let (): () = decode_postcard(&payload).map_err(|e| e.to_string())?;
                        encode_postcard(&ListPackagesResponse {
                            packages: pm_list(pm).await?,
                        })
                        .map_err(|e| e.to_string())
                    })),
                    "resolve" => WasmRpcOutput::Future(Box::pin(async move {
                        let req: ResolvePackageRequest =
                            decode_postcard(&payload).map_err(|e| e.to_string())?;
                        encode_postcard(&ResolvePackageResponse {
                            resolved_path: pm_resolve(pm, req.specifier, req.from_dir).await?,
                        })
                        .map_err(|e| e.to_string())
                    })),
                    "agent" => WasmRpcOutput::Future(Box::pin(async move {
                        let (): () = decode_postcard(&payload).map_err(|e| e.to_string())?;
                        encode_postcard(&pm_agent(pm).await?).map_err(|e| e.to_string())
                    })),
                    _ => WasmRpcOutput::Ready(Err(unknown_method_error(
                        SERVICE_PACKAGE_MANAGER,
                        method,
                    ))),
                }
            });
        let (h1, h2, h3, h4) = (Arc::clone(&pm), Arc::clone(&pm), Arc::clone(&pm), pm);
        svc.with_typed_package_manager(
            move |name| Box::pin(pm_get(Arc::clone(&h1), name)),
            move || Box::pin(pm_list(Arc::clone(&h2))),
            move |spec, from| Box::pin(pm_resolve(Arc::clone(&h3), spec, from)),
            move || Box::pin(pm_agent(Arc::clone(&h4))),
        )
    }
}

#[cfg(feature = "package-manager-bridge")]
pub use pm_bridge::package_manager_rpc_service;

// ---------------------------------------------------------------------------
// ntex HTTP Bridge (re-exported as crate::http)
// ---------------------------------------------------------------------------

#[cfg(feature = "ntex")]
pub mod ntex_http {
    use crate::abi::{HttpRequestEnvelope, HttpResponseEnvelope, WasmPluginAbiVersion};
    use crate::error::WasmHostError;
    use crate::loader::{WasmPluginHandle, WasmPluginHandleSlot};
    use cordis_core::Context;
    use cordis_core::lock::{read, write};
    use cordis_server::wasm::WasmHttpHandler;
    use cordis_server::{
        HttpRoute, RouteOptions, RoutePath, Server, ServerError, WasmPluginHandler,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, RwLock};

    pub const HTTP_ROUTE_EVENT_PREFIX: &str = "http:route:";
    pub type WasmHttpErrorHook = Arc<dyn Fn(&WasmHostError, &str) + Send + Sync + 'static>;
    type SharedErrorHook = Option<Arc<RwLock<Option<WasmHttpErrorHook>>>>;

    pub fn wasm_route_event_name(method: &str, path: &str) -> String {
        format!(
            "{HTTP_ROUTE_EVENT_PREFIX}{} {path}",
            method.to_ascii_uppercase()
        )
    }

    pub fn wasm_plugin_handler(
        event_name: impl Into<String>,
        handle: WasmPluginHandle,
    ) -> WasmPluginHandler {
        bytes_handler(
            event_name,
            WasmPluginHandleSlot::with_handle(handle),
            None,
            None,
        )
    }

    fn map_err(
        err: WasmHostError,
        error_hook: &SharedErrorHook,
        next_error_id: &Option<Arc<AtomicU64>>,
    ) -> ServerError {
        let id = match next_error_id {
            Some(c) => format!("wasm-http-{:016x}", c.fetch_add(1, Ordering::Relaxed) + 1),
            None => "wasm-http".to_owned(),
        };
        if let Some(slot) = error_hook
            && let Some(hook) = read(slot).clone()
        {
            hook(&err, &id);
        }
        ServerError::internal(format!("wasm plugin error (correlation_id: {id})"))
    }

    fn bytes_handler(
        event_name: impl Into<String>,
        slot: WasmPluginHandleSlot,
        error_hook: SharedErrorHook,
        next_error_id: Option<Arc<AtomicU64>>,
    ) -> WasmPluginHandler {
        let event_name = Arc::<str>::from(event_name.into());
        Arc::new(move |req_bytes: Vec<u8>| {
            let (slot, ev, hook, nid) = (
                slot.clone(),
                Arc::clone(&event_name),
                error_hook.clone(),
                next_error_id.clone(),
            );
            Box::pin(async move {
                let handle = slot
                    .get()
                    .ok_or_else(|| ServerError::internal("wasm plugin handle unavailable"))?;
                let res = if handle.abi_version() == WasmPluginAbiVersion::V0_1_0 {
                    handle.call_event(&ev, req_bytes).await
                } else {
                    match HttpRequestEnvelope::from_postcard(&req_bytes) {
                        Ok(req) => handle
                            .call_http_request(&ev, &req)
                            .await
                            .and_then(|r| Ok(r.to_postcard()?)),
                        Err(e) => Err(e.into()),
                    }
                };
                res.map_err(|e| map_err(e, &hook, &nid))
            })
        })
    }

    fn typed_handler(
        event_name: impl Into<String>,
        slot: WasmPluginHandleSlot,
        error_hook: SharedErrorHook,
        next_error_id: Option<Arc<AtomicU64>>,
    ) -> WasmHttpHandler {
        let event_name = Arc::<str>::from(event_name.into());
        Arc::new(move |request: HttpRequestEnvelope| {
            let (slot, ev, hook, nid) = (
                slot.clone(),
                Arc::clone(&event_name),
                error_hook.clone(),
                next_error_id.clone(),
            );
            Box::pin(async move {
                let handle = slot
                    .get()
                    .ok_or_else(|| ServerError::internal("wasm plugin handle unavailable"))?;
                let res = if handle.abi_version() == WasmPluginAbiVersion::V0_2_0 {
                    handle.call_http_request(&ev, &request).await
                } else {
                    match request.to_postcard() {
                        Ok(bytes) => handle
                            .call_event(&ev, bytes)
                            .await
                            .and_then(|b| Ok(HttpResponseEnvelope::from_postcard(&b)?)),
                        Err(e) => Err(e.into()),
                    }
                };
                res.map_err(|e| map_err(e, &hook, &nid))
            })
        })
    }

    #[derive(Clone)]
    pub struct WasmHttpBridge {
        server: Server,
        error_hook: Arc<RwLock<Option<WasmHttpErrorHook>>>,
        next_error_id: Arc<AtomicU64>,
    }

    impl WasmHttpBridge {
        pub fn new(server: Server) -> Self {
            Self {
                server,
                error_hook: Arc::new(RwLock::new(None)),
                next_error_id: Arc::new(AtomicU64::new(0)),
            }
        }
        pub fn server(&self) -> &Server {
            &self.server
        }
        pub fn with_error_hook(
            self,
            hook: impl Fn(&WasmHostError, &str) + Send + Sync + 'static,
        ) -> Self {
            self.set_error_hook(hook);
            self
        }
        pub fn set_error_hook(&self, hook: impl Fn(&WasmHostError, &str) + Send + Sync + 'static) {
            *write(&self.error_hook) = Some(Arc::new(hook));
        }
        pub fn handler(
            &self,
            event_name: impl Into<String>,
            handle: WasmPluginHandle,
        ) -> WasmPluginHandler {
            self.handler_from_slot(event_name, WasmPluginHandleSlot::with_handle(handle))
        }
        pub fn handler_from_slot(
            &self,
            event_name: impl Into<String>,
            slot: WasmPluginHandleSlot,
        ) -> WasmPluginHandler {
            bytes_handler(
                event_name,
                slot,
                Some(Arc::clone(&self.error_hook)),
                Some(Arc::clone(&self.next_error_id)),
            )
        }
        pub fn register_route(
            &self,
            ctx: &Context,
            method: &str,
            path: impl Into<RoutePath>,
            handle: WasmPluginHandle,
            options: RouteOptions,
        ) -> Result<Arc<HttpRoute>, ServerError> {
            let path = path.into();
            let event_name = wasm_route_event_name(method, path.as_str());
            self.register_route_with_event(ctx, method, path, event_name, handle, options)
        }
        pub fn register_route_with_event(
            &self,
            ctx: &Context,
            method: &str,
            path: impl Into<RoutePath>,
            event_name: impl Into<String>,
            handle: WasmPluginHandle,
            options: RouteOptions,
        ) -> Result<Arc<HttpRoute>, ServerError> {
            self.register_route_from_slot(
                ctx,
                method,
                path,
                event_name,
                WasmPluginHandleSlot::with_handle(handle),
                options,
            )
        }
        pub fn register_route_from_slot(
            &self,
            ctx: &Context,
            method: &str,
            path: impl Into<RoutePath>,
            event_name: impl Into<String>,
            slot: WasmPluginHandleSlot,
            options: RouteOptions,
        ) -> Result<Arc<HttpRoute>, ServerError> {
            let handler = typed_handler(
                event_name,
                slot,
                Some(Arc::clone(&self.error_hook)),
                Some(Arc::clone(&self.next_error_id)),
            );
            self.server
                .register_typed_wasm_route(ctx, method, path, handler, options)
        }
    }
}

// ---------------------------------------------------------------------------
// Server Route Registry & Bridge
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWasmRoute {
    pub route_id: u64,
    pub owner_id: Option<u64>,
    pub method: String,
    pub path: String,
    pub event_name: String,
}

#[cfg(feature = "ntex")]
struct DeferredMountTarget {
    ctx: Context,
    slot: crate::loader::WasmPluginHandleSlot,
}

#[cfg(feature = "ntex")]
#[doc(hidden)]
pub type BeforeMountHook = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

#[derive(Default)]
struct RouteRegistryInner {
    by_id: HashMap<u64, RegisteredWasmRoute>,
    by_key: HashMap<String, HashMap<String, u64>>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
    #[cfg(feature = "ntex")]
    http_bridge: Option<(u64, ntex_http::WasmHttpBridge)>,
    #[cfg(feature = "ntex")]
    default_route_options: cordis_server::RouteOptions,
    #[cfg(feature = "ntex")]
    mount_targets: HashMap<u64, DeferredMountTarget>,
    #[cfg(feature = "ntex")]
    mounted: HashMap<u64, Arc<cordis_server::HttpRoute>>,
    #[cfg(feature = "ntex")]
    before_mount_hook: Option<BeforeMountHook>,
}

impl RouteRegistryInner {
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
        if let Some(paths) = self.by_key.get_mut(upper_method) {
            paths.remove(path);
            if paths.is_empty() {
                self.by_key.remove(upper_method);
            }
        }
    }
    fn remove_existing_route(
        &mut self,
        route_id: u64,
        remove_key_if_matching: bool,
    ) -> Option<RegisteredWasmRoute> {
        #[cfg(feature = "ntex")]
        self.mount_targets.remove(&route_id);
        let route = self.by_id.remove(&route_id)?;
        if remove_key_if_matching && self.get_route_id(&route.method, &route.path) == Some(route_id)
        {
            self.remove_key(&route.method, &route.path);
        }
        if let Some(oid) = route.owner_id
            && let Some(set) = self.by_owner.get_mut(&oid)
        {
            set.remove(&route_id);
            if set.is_empty() {
                self.by_owner.remove(&oid);
            }
        }
        Some(route)
    }
}

#[derive(Clone)]
pub struct ServerRouteRegistry {
    next_id: Arc<AtomicU64>,
    max_routes_per_plugin: Option<usize>,
    max_global_routes: usize,
    inner: Arc<RwLock<RouteRegistryInner>>,
}

impl Default for ServerRouteRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerRouteRegistry {
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: None,
            max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    pub fn with_limits(max_routes_per_plugin: usize, max_global_routes: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: Some(max_routes_per_plugin),
            max_global_routes,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    #[cfg(feature = "ntex")]
    pub fn with_http_bridge(bridge: ntex_http::WasmHttpBridge) -> Self {
        let r = Self::new();
        let _ = r.attach_http_bridge(bridge);
        r
    }

    #[cfg(feature = "ntex")]
    pub fn with_http_bridge_and_limits(
        bridge: ntex_http::WasmHttpBridge,
        max_routes_per_plugin: usize,
        max_global_routes: usize,
    ) -> Self {
        let r = Self::with_limits(max_routes_per_plugin, max_global_routes);
        let _ = r.attach_http_bridge(bridge);
        r
    }

    #[cfg(feature = "ntex")]
    pub fn with_default_route_options(self, options: cordis_server::RouteOptions) -> Self {
        write(&self.inner).default_route_options = options;
        self
    }

    #[cfg(feature = "ntex")]
    fn record_mounted_route(
        &self,
        bridge_id: u64,
        route_id: u64,
        live_route: Arc<cordis_server::HttpRoute>,
    ) {
        let disposed_early = {
            let mut g = write(&self.inner);
            if g.by_id.contains_key(&route_id)
                && g.http_bridge
                    .as_ref()
                    .is_some_and(|(id, _)| *id == bridge_id)
            {
                g.mounted.insert(route_id, live_route);
                None
            } else {
                Some(live_route)
            }
        };
        if let Some(r) = disposed_early {
            r.dispose();
        }
    }

    #[cfg(feature = "ntex")]
    pub fn attach_http_bridge(&self, bridge: ntex_http::WasmHttpBridge) -> Result<u64, String> {
        let bridge_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (old_mounted, pending, opts) = {
            let mut g = write(&self.inner);
            g.http_bridge = Some((bridge_id, bridge.clone()));
            let old: Vec<_> = g.mounted.drain().map(|(_, r)| r).collect();
            let opts = g.default_route_options.clone();
            let pending: Vec<_> = g
                .mount_targets
                .iter()
                .filter_map(|(&rid, t)| {
                    let r = g.by_id.get(&rid)?;
                    Some((
                        rid,
                        r.method.clone(),
                        r.path.clone(),
                        r.event_name.clone(),
                        t.ctx.clone(),
                        t.slot.clone(),
                    ))
                })
                .collect();
            (old, pending, opts)
        };
        for r in old_mounted {
            r.dispose();
        }
        for (route_id, method, path, event_name, ctx, slot) in pending {
            let res = self
                .run_before_mount_hook()
                .map_err(cordis_server::ServerError::internal)
                .and_then(|()| {
                    bridge.register_route_from_slot(
                        &ctx,
                        &method,
                        path.as_str(),
                        event_name.as_str(),
                        slot,
                        opts.clone(),
                    )
                });
            match res {
                Ok(live) => self.record_mounted_route(bridge_id, route_id, live),
                Err(err) => {
                    self.detach_http_bridge_if(bridge_id);
                    return Err(format!(
                        "failed to mount live HTTP route \"{method} {path}\": {err}"
                    ));
                }
            }
        }
        Ok(bridge_id)
    }

    #[cfg(feature = "ntex")]
    fn detach_bridge_inner(&self, expected_id: Option<u64>) -> usize {
        let mounted: Vec<_> = {
            let mut g = write(&self.inner);
            if let Some(bid) = expected_id
                && !g.http_bridge.as_ref().is_some_and(|(id, _)| *id == bid)
            {
                return 0;
            }
            g.http_bridge = None;
            g.mounted.drain().map(|(_, r)| r).collect()
        };
        let count = mounted.len();
        for r in mounted {
            r.dispose();
        }
        count
    }

    #[cfg(feature = "ntex")]
    pub fn detach_http_bridge(&self) -> usize {
        self.detach_bridge_inner(None)
    }
    #[cfg(feature = "ntex")]
    pub fn detach_http_bridge_if(&self, bridge_id: u64) -> usize {
        self.detach_bridge_inner(Some(bridge_id))
    }
    #[cfg(feature = "ntex")]
    pub fn has_http_bridge(&self) -> bool {
        read(&self.inner).http_bridge.is_some()
    }
    #[cfg(feature = "ntex")]
    pub fn mounted_len(&self) -> usize {
        read(&self.inner).mounted.len()
    }
    #[doc(hidden)]
    pub fn method_bucket_count(&self) -> usize {
        read(&self.inner).by_key.len()
    }
    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn set_before_mount_hook(&self, hook: Option<BeforeMountHook>) {
        write(&self.inner).before_mount_hook = hook;
    }
    #[cfg(feature = "ntex")]
    fn run_before_mount_hook(&self) -> Result<(), String> {
        let hook = read(&self.inner).before_mount_hook.clone();
        if let Some(h) = hook {
            h()?;
        }
        Ok(())
    }

    fn ensure_owner_teardown(&self, caller: &WasmRpcCallerContext) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        if !write(&self.inner).hooked_owners.insert(owner_id) {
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
            write(&self.inner).hooked_owners.remove(&owner_id);
            return Err(format!(
                "failed to bind route cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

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
        let replaced_mounted;
        {
            let mut g = write(&self.inner);
            #[cfg(feature = "ntex")]
            let mut prev_mounted = None;
            if let Some(prev_id) = g.insert_key(route.method.clone(), route.path.clone(), route_id)
            {
                #[cfg(feature = "ntex")]
                {
                    prev_mounted = g.mounted.remove(&prev_id);
                }
                g.remove_existing_route(prev_id, false);
            }
            g.by_id.insert(route_id, route);
            #[cfg(feature = "ntex")]
            {
                replaced_mounted = prev_mounted;
            }
        }
        #[cfg(feature = "ntex")]
        if let Some(r) = replaced_mounted {
            r.dispose();
        }
        route_id
    }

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
        let (replaced_mounted, active_bridge, route_options);
        let route_id = {
            let mut g = write(&self.inner);
            let replacing_id = g.get_route_id(&method, &path);
            if let Some(existing_id) = replacing_id
                && let Some(existing) = g.by_id.get(&existing_id)
                && owner_id.is_some()
                && existing.owner_id != owner_id
            {
                return Err(format!(
                    "permission denied: route \"{method} {path}\" is already owned by another plugin"
                ));
            }
            if replacing_id.is_none() {
                if g.by_id.len() >= self.max_global_routes {
                    return Err(format!(
                        "route limit exceeded: global max {} routes reached",
                        self.max_global_routes
                    ));
                }
                if let Some(oid) = owner_id {
                    let cap = self
                        .max_routes_per_plugin
                        .map_or(caller.max_routes_per_plugin(), |c| {
                            c.min(caller.max_routes_per_plugin())
                        });
                    if g.by_owner.get(&oid).map_or(0, HashSet::len) >= cap {
                        return Err(format!(
                            "route limit exceeded: max {cap} routes allowed per plugin"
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
                    prev_mounted = g.mounted.remove(&prev_id);
                }
                g.remove_existing_route(prev_id, false);
            }
            g.insert_key(method.clone(), path.clone(), route_id);
            g.by_id.insert(
                route_id,
                RegisteredWasmRoute {
                    route_id,
                    owner_id,
                    method: method.clone(),
                    path: path.clone(),
                    event_name: event_name.clone(),
                },
            );
            if let Some(oid) = owner_id {
                g.by_owner.entry(oid).or_default().insert(route_id);
            }
            #[cfg(feature = "ntex")]
            {
                if let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle()) {
                    g.mount_targets.insert(
                        route_id,
                        DeferredMountTarget {
                            ctx: ctx.clone(),
                            slot: slot.clone(),
                        },
                    );
                }
                replaced_mounted = prev_mounted;
                active_bridge = g.http_bridge.clone();
                route_options = g.default_route_options.clone();
            }
            route_id
        };

        #[cfg(feature = "ntex")]
        if let Some(r) = replaced_mounted {
            r.dispose();
        }
        #[cfg(feature = "ntex")]
        if let Some((bridge_id, ref bridge)) = active_bridge
            && let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle())
        {
            let res = self
                .run_before_mount_hook()
                .map_err(cordis_server::ServerError::internal)
                .and_then(|()| {
                    bridge.register_route_from_slot(
                        ctx,
                        &method,
                        path.as_str(),
                        event_name.as_str(),
                        slot.clone(),
                        route_options,
                    )
                });
            match res {
                Ok(live) => self.record_mounted_route(bridge_id, route_id, live),
                Err(err) => {
                    let orphaned = {
                        let mut g = write(&self.inner);
                        let m = g.mounted.remove(&route_id);
                        g.remove_existing_route(route_id, true);
                        m
                    };
                    if let Some(r) = orphaned {
                        r.dispose();
                    }
                    return Err(format!("failed to mount live HTTP route: {err}"));
                }
            }
        }
        Ok(route_id)
    }

    pub fn unregister(&self, route_id: u64) -> bool {
        self.unregister_for_caller(&WasmRpcCallerContext::host(), route_id)
            .unwrap_or(false)
    }

    pub fn unregister_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        route_id: u64,
    ) -> Result<bool, String> {
        #[cfg(feature = "ntex")]
        let mounted_route;
        {
            let mut g = write(&self.inner);
            let Some(route) = g.by_id.get(&route_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && route.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: route {route_id} is owned by another plugin"
                ));
            }
            #[cfg(feature = "ntex")]
            {
                mounted_route = g.mounted.remove(&route_id);
            }
            g.remove_existing_route(route_id, true);
        }
        #[cfg(feature = "ntex")]
        if let Some(r) = mounted_route {
            r.dispose();
        }
        Ok(true)
    }

    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        #[cfg(feature = "ntex")]
        let mut mounted_routes = Vec::new();
        let removed = {
            let mut g = write(&self.inner);
            g.hooked_owners.remove(&owner_id);
            let Some(route_ids) = g.by_owner.remove(&owner_id) else {
                return 0;
            };
            let mut removed = 0usize;
            for route_id in route_ids {
                if let Some(route) = g.by_id.remove(&route_id) {
                    g.remove_key(&route.method, &route.path);
                    removed += 1;
                }
                #[cfg(feature = "ntex")]
                {
                    g.mount_targets.remove(&route_id);
                    if let Some(r) = g.mounted.remove(&route_id) {
                        mounted_routes.push(r);
                    }
                }
            }
            removed
        };
        #[cfg(feature = "ntex")]
        for r in mounted_routes {
            r.dispose();
        }
        removed
    }

    pub fn owner_route_count(&self, owner_id: u64) -> usize {
        read(&self.inner)
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    pub fn lookup(&self, method: &str, path: &str) -> Option<RegisteredWasmRoute> {
        let g = read(&self.inner);
        let route_id = if !method.bytes().any(|b| b.is_ascii_lowercase()) {
            g.get_route_id(method, path)?
        } else {
            g.get_route_id(&method.to_ascii_uppercase(), path)?
        };
        g.by_id.get(&route_id).cloned()
    }

    pub fn len(&self) -> usize {
        read(&self.inner).by_id.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub async fn dispatch(
        &self,
        handle: &WasmPluginHandle,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let Some(route) = self.lookup(&request.method, &request.path) else {
            return Ok(HttpResponseEnvelope::new(404, b"route not found".to_vec()));
        };
        handle.call_http_request(&route.event_name, request).await
    }

    pub(crate) fn register_validated_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        method: String,
        path: String,
        event_name: String,
    ) -> Result<u64, String> {
        if method.trim().is_empty() || path.trim().is_empty() || event_name.trim().is_empty() {
            return Err("route method, path, and event_name must be non-empty".to_owned());
        }
        self.register_for_caller(caller, method, path, event_name)
    }
}

pub fn server_rpc_service(registry: ServerRouteRegistry) -> WasmRpcService {
    let r1 = registry.clone();
    WasmRpcService::new_sync_with_context(SERVICE_SERVER, move |c, method, payload| match method {
        "register_route" => rpc_sync(&payload, |req: RegisterRouteRequest| {
            Ok(RegisterRouteResponse {
                route_id: r1.register_validated_for_caller(
                    c,
                    req.method,
                    req.path,
                    req.event_name,
                )?,
            })
        }),
        "unregister_route" => rpc_sync(&payload, |req: UnregisterRouteRequest| {
            Ok(UnregisterRouteResponse {
                removed: r1.unregister_for_caller(c, req.route_id)?,
            })
        }),
        _ => Err(unknown_method_error(SERVICE_SERVER, method)),
    })
    .with_typed_server(registry)
}

#[cfg(feature = "ntex")]
pub fn server_rpc_service_with_bridge(bridge: ntex_http::WasmHttpBridge) -> WasmRpcService {
    server_rpc_service(ServerRouteRegistry::with_http_bridge(bridge))
}

// ---------------------------------------------------------------------------
// Timer Bridge
// ---------------------------------------------------------------------------

struct OwnedTimer {
    owner_id: Option<u64>,
    name: Option<String>,
    scoped_registry_name: Option<String>,
    handle: Option<TimerHandle>,
    _abort_sub: Option<AbortSubscription>,
}

impl OwnedTimer {
    fn dispose(self) {
        if let Some(h) = self.handle {
            h.dispose();
        }
        drop(self._abort_sub);
    }
}

#[derive(Default)]
struct TimerRegistryInner {
    by_id: HashMap<u64, OwnedTimer>,
    by_owner: HashMap<u64, HashSet<u64>>,
    named_by_owner: HashMap<Option<u64>, HashMap<String, u64>>,
}

impl TimerRegistryInner {
    fn remove_entry_by_id(&mut self, timer_id: u64) -> Option<OwnedTimer> {
        let entry = self.by_id.remove(&timer_id)?;
        if let Some(oid) = entry.owner_id
            && let Some(set) = self.by_owner.get_mut(&oid)
        {
            set.remove(&timer_id);
            if set.is_empty() {
                self.by_owner.remove(&oid);
            }
        }
        if let Some(ref name) = entry.name
            && let Some(map) = self.named_by_owner.get_mut(&entry.owner_id)
        {
            if map.get(name).copied() == Some(timer_id) {
                map.remove(name);
            }
            if map.is_empty() {
                self.named_by_owner.remove(&entry.owner_id);
            }
        }
        Some(entry)
    }
}

struct TimerRegistryState {
    next_id: AtomicU64,
    max_global_timers: usize,
    inner: Mutex<TimerRegistryInner>,
}

struct NamedTimeoutCleanupGuard {
    state: Arc<TimerRegistryState>,
    timer_id: u64,
    armed: bool,
}

impl NamedTimeoutCleanupGuard {
    fn finish(&mut self) {
        if self.armed {
            self.armed = false;
            self.state.remove_fired(self.timer_id);
        }
    }
}

impl Drop for NamedTimeoutCleanupGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

fn map_named_timer_info(name: String, timer_id: u64, info: HostNamedTimerInfo) -> NamedTimerInfo {
    let kind = match info.kind {
        HostNamedTimerKind::Timeout { delay_ms } => NamedTimerKind::Timeout { delay_ms },
        HostNamedTimerKind::Interval { delay_ms } => NamedTimerKind::Interval { delay_ms },
        HostNamedTimerKind::Cron {
            expression,
            utc_offset_secs,
        } => NamedTimerKind::Cron {
            expression,
            utc_offset_secs,
        },
    };
    NamedTimerInfo {
        name,
        timer_id,
        kind,
        next_run_utc_ms: info.next_run_utc_ms,
        paused: info.paused,
        last_run_utc_ms: info.last_run_utc_ms,
        run_count: info.run_count,
        skipped_count: info.skipped_count,
        running: info.running,
    }
}

impl TimerRegistryState {
    fn new(max_global_timers: usize) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            max_global_timers,
            inner: Mutex::new(TimerRegistryInner::default()),
        })
    }

    fn check_limits(
        &self,
        g: &TimerRegistryInner,
        caller: &WasmRpcCallerContext,
    ) -> Result<(), String> {
        if g.by_id.len() >= self.max_global_timers {
            return Err(format!(
                "timer limit exceeded: global max {} active timers reached",
                self.max_global_timers
            ));
        }
        if let Some(oid) = caller.owner_id()
            && g.by_owner.get(&oid).map_or(0, HashSet::len) >= caller.max_active_timers()
        {
            return Err(format!(
                "timer limit exceeded: max {} active timers allowed per plugin",
                caller.max_active_timers()
            ));
        }
        Ok(())
    }

    fn insert_reserved(
        &self,
        g: &mut TimerRegistryInner,
        owner_id: Option<u64>,
        name: Option<String>,
        scoped_registry_name: Option<String>,
    ) -> u64 {
        let timer_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        g.by_id.insert(
            timer_id,
            OwnedTimer {
                owner_id,
                name: name.clone(),
                scoped_registry_name,
                handle: None,
                _abort_sub: None,
            },
        );
        if let Some(oid) = owner_id {
            g.by_owner.entry(oid).or_default().insert(timer_id);
        }
        if let Some(name) = name {
            g.named_by_owner
                .entry(owner_id)
                .or_default()
                .insert(name, timer_id);
        }
        timer_id
    }

    fn reserve(&self, caller: &WasmRpcCallerContext) -> Result<u64, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.check_limits(&g, caller)?;
        Ok(self.insert_reserved(&mut g, caller.owner_id(), None, None))
    }

    fn reserve_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: String,
        policy: ConflictPolicy,
    ) -> Result<(u64, String, Option<OwnedTimer>), String> {
        let owner_id = caller.owner_id();
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let existing_id = g
            .named_by_owner
            .get(&owner_id)
            .and_then(|m| m.get(&name))
            .copied();
        let replaced = if let Some(old_id) = existing_id {
            match policy {
                ConflictPolicy::Reject => {
                    return Err(format!("named timer '{name}' already exists"));
                }
                ConflictPolicy::Replace => g.remove_entry_by_id(old_id),
            }
        } else {
            self.check_limits(&g, caller)?;
            None
        };
        let timer_id = self.insert_reserved(&mut g, owner_id, Some(name), None);
        let scoped = format!("w:{timer_id}");
        if let Some(entry) = g.by_id.get_mut(&timer_id) {
            entry.scoped_registry_name = Some(scoped.clone());
        }
        Ok((timer_id, scoped, replaced))
    }

    fn attach_handle(
        &self,
        timer_id: u64,
        handle: TimerHandle,
        abort_sub: Option<AbortSubscription>,
    ) {
        let early = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = g.by_id.get_mut(&timer_id) {
                entry.handle = Some(handle);
                entry._abort_sub = abort_sub;
                None
            } else {
                Some((handle, abort_sub))
            }
        };
        if let Some((h, s)) = early {
            drop(s);
            h.dispose();
        }
    }

    fn remove_fired(&self, timer_id: u64) {
        let _ = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove_entry_by_id(timer_id);
    }

    fn lookup_named(&self, caller: &WasmRpcCallerContext, name: &str) -> Option<(u64, String)> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let tid = *g.named_by_owner.get(&caller.owner_id())?.get(name)?;
        let scoped = g.by_id.get(&tid)?.scoped_registry_name.as_ref()?.clone();
        Some((tid, scoped))
    }

    fn list_named_entries(&self, caller: &WasmRpcCallerContext) -> Vec<(String, u64, String)> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(map) = g.named_by_owner.get(&caller.owner_id()) else {
            return Vec::new();
        };
        map.iter()
            .filter_map(|(name, &tid)| {
                let scoped = g.by_id.get(&tid)?.scoped_registry_name.as_ref()?.clone();
                Some((name.clone(), tid, scoped))
            })
            .collect()
    }

    fn prune_if_attached(&self, timer_id: u64) {
        let removed = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.by_id
                .get(&timer_id)
                .is_some_and(|e| e.handle.is_some())
                .then(|| g.remove_entry_by_id(timer_id))
                .flatten()
        };
        drop(removed);
    }

    fn cancel_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        timer_id: u64,
    ) -> Result<bool, String> {
        let removed = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = g.by_id.get(&timer_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && entry.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: timer {timer_id} is owned by another plugin"
                ));
            }
            g.remove_entry_by_id(timer_id)
        };
        if let Some(entry) = removed {
            entry.dispose();
        }
        Ok(true)
    }

    fn cancel_named_for_caller(&self, caller: &WasmRpcCallerContext, name: &str) -> bool {
        let removed = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(&tid) = g
                .named_by_owner
                .get(&caller.owner_id())
                .and_then(|m| m.get(name))
            else {
                return false;
            };
            g.remove_entry_by_id(tid)
        };
        removed.map(|e| e.dispose()).is_some()
    }

    fn clear_all(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.by_owner.clear();
        g.named_by_owner.clear();
        let entries = std::mem::take(&mut g.by_id);
        drop(g);
        drop(entries);
    }
}

#[derive(Clone)]
pub(crate) struct TimerBridgeCore {
    ctx: Context,
    base_timer: Arc<TimerService>,
    state: Arc<TimerRegistryState>,
}

impl TimerBridgeCore {
    fn scoped_timer(&self, caller: &WasmRpcCallerContext) -> Result<TimerService, String> {
        let timer = if let Some(caller_ctx) = caller.ctx() {
            let scoped = Scoped::new(
                Arc::clone(&self.base_timer),
                self.ctx.clone(),
                caller_ctx.clone(),
                caller_ctx.clone(),
            );
            TimerService::from_scoped(&scoped)
        } else {
            (*self.base_timer).clone()
        };
        (!timer.is_disposed())
            .then_some(timer)
            .ok_or_else(|| "timer scope has been disposed".to_owned())
    }

    fn attach(&self, caller: &WasmRpcCallerContext, timer_id: u64, handle: TimerHandle) {
        let abort_sub = caller.ctx().map(|caller_ctx| {
            let state = Arc::clone(&self.state);
            caller_ctx
                .fiber()
                .signal()
                .on_abort_scoped(move || state.remove_fired(timer_id))
        });
        self.state.attach_handle(timer_id, handle, abort_sub);
    }

    fn check_interval(caller: &WasmRpcCallerContext, delay_ms: u64) -> Result<(), String> {
        if delay_ms < caller.min_timer_interval_ms() {
            return Err(format!(
                "timer interval {}ms is below minimum allowed {}ms",
                delay_ms,
                caller.min_timer_interval_ms()
            ));
        }
        Ok(())
    }

    pub(crate) fn schedule(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleTimerRequest,
    ) -> Result<u64, String> {
        let timer = self.scoped_timer(caller)?;
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;
        if req.repeat {
            Self::check_interval(caller, req.delay_ms)?;
        }
        let timer_id = self.state.reserve(caller)?;
        let delay = Duration::from_millis(req.delay_ms);
        let ctx = self.ctx.clone();
        let envelope = WasmEventEnvelope {
            event_name: req.event_name,
            payload: req.payload,
            hops,
        };
        let handle = if req.repeat {
            timer.interval_cb(delay, move || {
                let _ = ctx.events().emit::<WasmEvent>(&envelope);
            })
        } else {
            let state = Arc::clone(&self.state);
            timer.timeout_cb(delay, move || {
                state.remove_fired(timer_id);
                let _ = ctx.events().emit::<WasmEvent>(&envelope);
            })
        };
        self.attach(caller, timer_id, handle);
        Ok(timer_id)
    }

    pub(crate) fn cancel(
        &self,
        caller: &WasmRpcCallerContext,
        timer_id: u64,
    ) -> Result<bool, String> {
        self.state.cancel_for_caller(caller, timer_id)
    }

    pub(crate) fn cancel_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: &str,
    ) -> Result<bool, String> {
        Ok(self.state.cancel_named_for_caller(caller, name))
    }

    pub(crate) fn schedule_cron(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleCronRequest,
    ) -> Result<u64, String> {
        let timer = self.scoped_timer(caller)?;
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;
        let schedule = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs)
            .map_err(|e| format!("invalid cron expression: {e}"))?;
        let timer_id = self.state.reserve(caller)?;
        let envelope = WasmEventEnvelope {
            event_name: req.event_name,
            payload: req.payload,
            hops,
        };
        let ctx = self.ctx.clone();
        let handle = timer.cron_cb(&schedule, move || {
            let _ = ctx.events().emit::<WasmEvent>(&envelope);
        });
        self.attach(caller, timer_id, handle);
        Ok(timer_id)
    }

    pub(crate) fn schedule_named(
        &self,
        caller: &WasmRpcCallerContext,
        req: ScheduleNamedTimerRequest,
    ) -> Result<u64, String> {
        if req.name.is_empty() {
            return Err("timer name must not be empty".to_owned());
        }
        let timer = self.scoped_timer(caller)?;
        caller.check_event_capability(&req.event_name)?;
        let hops = caller.next_event_hops(&req.event_name)?;
        enum Parsed {
            Timeout(Duration),
            Interval(Duration),
            Cron(CronSchedule),
        }
        let parsed = match req.kind {
            NamedTimerKind::Timeout { delay_ms } => {
                Parsed::Timeout(Duration::from_millis(delay_ms))
            }
            NamedTimerKind::Interval { delay_ms } => {
                Self::check_interval(caller, delay_ms)?;
                Parsed::Interval(Duration::from_millis(delay_ms))
            }
            NamedTimerKind::Cron {
                expression,
                utc_offset_secs,
            } => Parsed::Cron(
                CronSchedule::parse_with_offset(&expression, utc_offset_secs)
                    .map_err(|e| format!("invalid cron expression: {e}"))?,
            ),
        };
        let (timer_id, scoped_name, replaced) =
            self.state.reserve_named(caller, req.name, req.policy)?;
        if let Some(old) = replaced {
            old.dispose();
        }
        let ctx = self.ctx.clone();
        let envelope = WasmEventEnvelope {
            event_name: req.event_name,
            payload: req.payload,
            hops,
        };
        let policy = cordis_timer::ConflictPolicy::Replace;
        let result = match parsed {
            Parsed::Timeout(delay) => {
                let mut guard = NamedTimeoutCleanupGuard {
                    state: Arc::clone(&self.state),
                    timer_id,
                    armed: true,
                };
                timer.named_timeout_cb(scoped_name, delay, policy, move || {
                    guard.finish();
                    let _ = ctx.events().emit::<WasmEvent>(&envelope);
                })
            }
            Parsed::Interval(delay) => {
                timer.named_interval_cb(scoped_name, delay, policy, move || {
                    let _ = ctx.events().emit::<WasmEvent>(&envelope);
                })
            }
            Parsed::Cron(schedule) => {
                timer.named_cron_cb(scoped_name, schedule, policy, move || {
                    let _ = ctx.events().emit::<WasmEvent>(&envelope);
                })
            }
        };
        match result {
            Ok(handle) => {
                self.attach(caller, timer_id, handle);
                Ok(timer_id)
            }
            Err(err) => {
                self.state.remove_fired(timer_id);
                Err(err.to_string())
            }
        }
    }

    pub(crate) fn toggle_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: &str,
        pause: bool,
    ) -> Result<bool, String> {
        let Some((timer_id, scoped)) = self.state.lookup_named(caller, name) else {
            return Ok(false);
        };
        let ok = if pause {
            self.base_timer.pause_named_timer(&scoped)
        } else {
            self.base_timer.resume_named_timer(&scoped)
        };
        if !ok {
            self.state.prune_if_attached(timer_id);
        }
        Ok(ok)
    }

    pub(crate) fn get_named(
        &self,
        caller: &WasmRpcCallerContext,
        name: String,
    ) -> Result<Option<NamedTimerInfo>, String> {
        let Some((timer_id, scoped)) = self.state.lookup_named(caller, &name) else {
            return Ok(None);
        };
        match self.base_timer.get_named_timer(&scoped) {
            Some(info) => Ok(Some(map_named_timer_info(name, timer_id, info))),
            None => {
                self.state.prune_if_attached(timer_id);
                Ok(None)
            }
        }
    }

    pub(crate) fn list_named(
        &self,
        caller: &WasmRpcCallerContext,
    ) -> Result<Vec<NamedTimerInfo>, String> {
        let mut timers = Vec::new();
        for (name, timer_id, scoped) in self.state.list_named_entries(caller) {
            if let Some(info) = self.base_timer.get_named_timer(&scoped) {
                timers.push(map_named_timer_info(name, timer_id, info));
            } else {
                self.state.prune_if_attached(timer_id);
            }
        }
        timers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(timers)
    }
}

pub fn timer_rpc_service(ctx: Context) -> WasmRpcService {
    timer_rpc_service_with_global_limit(ctx, DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS)
}

pub fn timer_rpc_service_with_global_limit(
    ctx: Context,
    max_global_timers: usize,
) -> WasmRpcService {
    let state = TimerRegistryState::new(max_global_timers);
    let state_scope = Arc::clone(&state);
    ctx.fiber()
        .signal()
        .on_abort(move || state_scope.clear_all());
    let core = TimerBridgeCore {
        base_timer: Arc::new(TimerService::for_context(&ctx)),
        ctx,
        state,
    };
    let rpc = core.clone();
    let svc =
        WasmRpcService::new_sync_with_context(
            SERVICE_TIMER,
            move |c, method, payload| match method {
                "schedule" => rpc_sync(&payload, |req: ScheduleTimerRequest| {
                    Ok(ScheduleTimerResponse {
                        timer_id: rpc.schedule(c, req)?,
                    })
                }),
                "cancel" => rpc_sync(&payload, |req: CancelTimerRequest| {
                    Ok(CancelTimerResponse {
                        cancelled: rpc.state.cancel_for_caller(c, req.timer_id)?,
                    })
                }),
                "schedule_cron" => rpc_sync(&payload, |req: ScheduleCronRequest| {
                    Ok(ScheduleTimerResponse {
                        timer_id: rpc.schedule_cron(c, req)?,
                    })
                }),
                "schedule_named" => rpc_sync(&payload, |req: ScheduleNamedTimerRequest| {
                    Ok(ScheduleTimerResponse {
                        timer_id: rpc.schedule_named(c, req)?,
                    })
                }),
                "pause_named" => rpc_sync(&payload, |req: NamedTimerRequest| {
                    Ok(PauseNamedTimerResponse {
                        paused: rpc.toggle_named(c, &req.name, true)?,
                    })
                }),
                "resume_named" => rpc_sync(&payload, |req: NamedTimerRequest| {
                    Ok(ResumeNamedTimerResponse {
                        resumed: rpc.toggle_named(c, &req.name, false)?,
                    })
                }),
                "cancel_named" => rpc_sync(&payload, |req: NamedTimerRequest| {
                    Ok(CancelTimerResponse {
                        cancelled: rpc.state.cancel_named_for_caller(c, &req.name),
                    })
                }),
                "get_named" => rpc_sync(&payload, |req: NamedTimerRequest| {
                    Ok(GetNamedTimerResponse {
                        info: rpc.get_named(c, req.name)?,
                    })
                }),
                "list_named" => rpc_sync(&payload, |(): ()| {
                    Ok(ListNamedTimersResponse {
                        timers: rpc.list_named(c)?,
                    })
                }),
                _ => Err(unknown_method_error(SERVICE_TIMER, method)),
            },
        );
    svc.with_typed_timer(core)
}
