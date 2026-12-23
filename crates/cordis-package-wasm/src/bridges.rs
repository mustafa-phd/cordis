//! Typed `cordis:plugin@0.2.0` host service bridges (HTTP, Env, Logger, Variables, Server, Timer, KV, SSR).

use crate::abi::*;
use crate::error::WasmHostError;
use crate::host::{
    OutboundHostMatcher, WasmEvent, WasmRpcCallerContext, WasmRpcOutput, WasmRpcService,
    format_capability_denial_with_source,
};
use crate::limits::{DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS, DEFAULT_MAX_GLOBAL_ROUTES};
use crate::loader::WasmPluginHandle;
use crate::signature::{WasmTrustStore, decode_versioned_postcard_envelope, sign_ml_dsa_65_digest};
use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature,
};
use cordis_core::lock::{lock, read, write};
use cordis_core::{AbortSubscription, Context, EffectOutput, Scoped};
use cordis_http::ssrf::{
    DnsCacheConfig, SsrfDnsCache, SsrfError, is_blocked_hostname, is_blocked_ip,
};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use cordis_timer::{
    CronSchedule, NamedTimerInfo as HostNamedTimerInfo, NamedTimerKind as HostNamedTimerKind,
    TimerHandle, TimerService,
};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::{Host, Url};

fn unknown_method(svc: &'static str, m: &str) -> String {
    format!("unknown method \"{m}\" on service \"{svc}\"")
}
fn rpc_sync<Req: DeserializeOwned, Resp: Serialize>(
    payload: &[u8],
    f: impl FnOnce(Req) -> Result<Resp, String>,
) -> Result<Vec<u8>, String> {
    let req: Req = decode_postcard(payload).map_err(|e| e.to_string())?;
    encode_postcard(&f(req)?).map_err(|e| e.to_string())
}
fn rpc_sync_bounded<Req: DeserializeOwned, Resp: Serialize>(
    payload: &[u8],
    max_bytes: usize,
    f: impl FnOnce(Req) -> Result<Resp, String>,
) -> Result<Vec<u8>, String> {
    if payload.len() > max_bytes {
        return Err(format!(
            "kv rpc request payload ({} bytes) exceeds maximum ({max_bytes} bytes)",
            payload.len()
        ));
    }
    let out = rpc_sync(payload, f)?;
    if out.len() > max_bytes {
        return Err(format!(
            "kv rpc response payload ({} bytes) exceeds maximum ({max_bytes} bytes)",
            out.len()
        ));
    }
    Ok(out)
}
#[inline]
const fn postcard_varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

// --- Outbound HTTP SSRF Policy & Bridge ---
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
            allowed_schemes: HashSet::from(["http".into(), "https".into()]),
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
    pub fn with_allow_private_ips(mut self, v: bool) -> Self {
        self.allow_private_ips = v;
        self
    }
    pub fn with_allow_loopback(mut self, v: bool) -> Self {
        self.allow_loopback = v;
        self
    }
    pub fn with_max_redirects(mut self, v: usize) -> Self {
        self.max_redirects = v;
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
    pub fn with_dns_cache_max_entries(mut self, max: usize) -> Self {
        self.dns_cache_max_entries = max;
        self.dns_cache = Arc::new(RwLock::new(PolicyDnsCache::new(self.dns_cache_ttl, max)));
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
    pub async fn validate_url(&self, raw: &str, c: &WasmRpcCallerContext) -> Result<Url, String> {
        self.validate_and_resolve_url_shared(raw, c)
            .await
            .map(|(u, _)| u)
    }
    pub async fn validate_and_resolve_url(
        &self,
        raw: &str,
        c: &WasmRpcCallerContext,
    ) -> Result<(Url, Vec<SocketAddr>), String> {
        self.validate_and_resolve_url_shared(raw, c)
            .await
            .map(|(u, a)| (u, a.to_vec()))
    }
    async fn validate_and_resolve_url_shared(
        &self,
        raw: &str,
        caller: &WasmRpcCallerContext,
    ) -> Result<(Url, Arc<[SocketAddr]>), String> {
        let t = raw.trim();
        if t.is_empty() {
            return Err("http request url must be non-empty".into());
        }
        let parsed =
            Url::parse(t).map_err(|e| format!("invalid outbound http url \"{t}\": {e}"))?;
        let scheme = parsed.scheme();
        if !self.allowed_schemes.contains(scheme) {
            return Err(format!(
                "ssrf protection denied outbound request with forbidden scheme \"{scheme}\""
            ));
        }
        let Some(host) = parsed.host() else {
            return Err(format!("invalid outbound http url \"{t}\": missing host"));
        };
        if let Some(ref m) = self.allowed_hosts
            && !m.is_allowed(&parsed)
        {
            return Err(format_capability_denial_with_source(
                caller.plugin_name(),
                "outbound host",
                parsed.host_str().unwrap_or(t),
                "allowed_outbound_hosts",
                caller.capability_source(),
            ));
        }
        caller.check_outbound_host(&parsed)?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let addrs: Arc<[SocketAddr]> = match host {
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
            Host::Domain(d) => {
                if !self.allow_loopback && is_blocked_hostname(d) {
                    return Err(format!(
                        "ssrf protection denied outbound request to loopback host \"{d}\""
                    ));
                }
                if !self.allow_private_ips
                    && !self.dns_cache_ttl.is_zero()
                    && self.dns_cache_max_entries > 0
                {
                    self.current_dns_cache().resolve_host_port_with_loopback(d, port, self.allow_loopback).await.map_err(|e| match e {
                        SsrfError::BlockedHostname { .. } => format!("ssrf protection denied outbound request to loopback host \"{d}\""),
                        SsrfError::BlockedIp { ip, .. } => format!("ssrf protection denied outbound request to forbidden IP address {ip}"),
                        o => format!("failed to resolve outbound host \"{d}\": {o}"),
                    })?.into()
                } else {
                    let mut out = Vec::new();
                    for a in tokio::net::lookup_host((d, port))
                        .await
                        .map_err(|e| format!("failed to resolve outbound host \"{d}\": {e}"))?
                    {
                        self.check_ip(a.ip())?;
                        out.push(a);
                    }
                    if out.is_empty() {
                        return Err(format!(
                            "failed to resolve outbound host \"{d}\": no addresses returned"
                        ));
                    }
                    Arc::from(out)
                }
            }
        };
        Ok((parsed, addrs))
    }
}
fn ipv4_pair(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}
fn classify_v4(ip: Ipv4Addr, allow_lo: bool) -> Option<&'static str> {
    if ip.is_unspecified() || ip.octets()[0] == 0 {
        Some("unspecified")
    } else if ip.is_loopback() {
        (!allow_lo).then_some("loopback")
    } else if ip.is_multicast() {
        Some("multicast")
    } else if ip.is_broadcast() {
        Some("broadcast")
    } else {
        None
    }
}
fn classify_always_forbidden_ip(ip: IpAddr, allow_lo: bool) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4, allow_lo),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_v4(v4, allow_lo);
            }
            if v6.is_unspecified() {
                return Some("unspecified");
            }
            if v6.is_loopback() {
                return (!allow_lo).then_some("loopback");
            }
            if v6.is_multicast() {
                return Some("multicast");
            }
            let s = v6.segments();
            if s[0..6] == [0; 6] || (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4]) {
                return classify_v4(ipv4_pair(s[6], s[7]), allow_lo);
            }
            if s[0] == 0x0100 && s[1..4] == [0; 3] {
                return Some("discard");
            }
            if s[0] == 0x2002 {
                return classify_v4(ipv4_pair(s[1], s[2]), allow_lo);
            }
            if s[0] == 0x2001 && s[1] == 0x0000 {
                return classify_v4(ipv4_pair(!s[6], !s[7]), allow_lo);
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
pub fn http_rpc_service<
    F: Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
>(
    executor: F,
) -> WasmRpcService {
    let exec: HttpRpcExecutor = Arc::new(executor);
    let e1 = Arc::clone(&exec);
    WasmRpcService::new_dispatch(SERVICE_HTTP, move |_, method, payload| match method {
        "request" => {
            let e = Arc::clone(&e1);
            WasmRpcOutput::Future(Box::pin(async move {
                let req: HttpRpcRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
                encode_postcard(&e(req).await?).map_err(|e| e.to_string())
            }))
        }
        _ => WasmRpcOutput::Ready(Err(unknown_method(SERVICE_HTTP, method))),
    })
    .with_typed_http(move |_, req| exec(req))
}
#[cfg(feature = "http-bridge")]
fn execute_http_client_request(
    http: Arc<cordis_http::Http>,
    policy: Arc<WasmHttpPolicy>,
    caller: Arc<WasmRpcCallerContext>,
    req: HttpRpcRequest,
) -> BoxFuture<'static, Result<HttpRpcResponse, String>> {
    let max_bytes = caller.max_payload_bytes();
    Box::pin(async move {
        if req.url.trim().is_empty() {
            return Err("http request url must be non-empty".into());
        }
        let (mut cur_url, mut cur_headers, mut cur_body) =
            (req.url, req.headers, cordis_http::Bytes::from(req.body));
        let mut cur_method = if req.method.trim().is_empty() {
            "GET".into()
        } else {
            req.method.to_ascii_uppercase()
        };
        for hop in 0..=policy.max_redirects {
            let (url, addrs) = policy.validate_and_resolve_url(&cur_url, &caller).await?;
            let mut cfg = cordis_http::RequestConfig::new();
            cfg.method = Some(cur_method.clone());
            cfg.redirect = cordis_http::RedirectMode::Manual;
            cfg.pinned_addrs = Some(addrs);
            cfg.block_private_ips = !policy.allow_private_ips;
            cfg.allow_loopback = policy.allow_loopback;
            for (k, v) in &cur_headers {
                if !matches!(
                    k.to_ascii_lowercase().as_str(),
                    "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "proxy-connection"
                        | "keep-alive"
                        | "upgrade"
                        | "host"
                ) {
                    cfg.config.headers.push_append(k.clone(), v.clone());
                }
            }
            if let Some(ms) = req.timeout_ms {
                cfg.config.timeout = Some(ms);
            }
            if !cur_body.is_empty() {
                cfg.body = cordis_http::RequestBody::bytes(cur_body.clone());
            }
            let resp = http
                .request(url.as_str(), cfg)
                .await
                .map_err(|e| e.to_string())?;
            let status = resp.status;
            let loc = matches!(status, 301 | 302 | 303 | 307 | 308)
                .then(|| {
                    resp.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .map(|(_, v)| v.to_owned())
                })
                .flatten();
            if let Some(loc) = loc {
                resp.body.cancel();
                if hop >= policy.max_redirects {
                    return Err(format!(
                        "http redirect limit exceeded: max {} redirects allowed",
                        policy.max_redirects
                    ));
                }
                let next = url
                    .join(&loc)
                    .map_err(|e| format!("invalid redirect location \"{loc}\": {e}"))?;
                if next.origin() != url.origin() {
                    cur_headers.retain(|(k, _)| {
                        !matches!(
                            k.to_ascii_lowercase().as_str(),
                            "authorization" | "cookie" | "proxy-authorization" | "host"
                        )
                    });
                }
                if status == 303 || ((status == 301 || status == 302) && cur_method == "POST") {
                    if cur_method != "HEAD" {
                        cur_method = "GET".into();
                    }
                    cur_body = cordis_http::Bytes::new();
                    cur_headers.retain(|(k, _)| {
                        !matches!(
                            k.to_ascii_lowercase().as_str(),
                            "content-length" | "content-type" | "transfer-encoding"
                        )
                    });
                }
                cur_url = next.into();
                continue;
            }
            let headers = resp
                .headers
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            let mut body = Vec::with_capacity(response_initial_capacity(&resp.headers, max_bytes));
            let mut stream = resp.stream();
            while let Some(chunk) = stream.next().await {
                let b = chunk.map_err(|e| e.to_string())?;
                if body.len().saturating_add(b.len()) > max_bytes {
                    resp.body.cancel();
                    return Err(format!(
                        "http response body exceeds max_payload_bytes ({max_bytes})"
                    ));
                }
                body.extend_from_slice(&b);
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
                encode_postcard(&execute_http_client_request(h, p, c, req).await?)
                    .map_err(|e| e.to_string())
            }))
        }
        _ => WasmRpcOutput::Ready(Err(unknown_method(SERVICE_HTTP, method))),
    })
    .with_typed_http(move |c, req| {
        execute_http_client_request(Arc::clone(&http), Arc::clone(&policy), c, req)
    })
}
#[cfg(feature = "http-bridge")]
#[doc(hidden)]
pub fn response_initial_capacity(headers: &cordis_http::HttpHeaders, max: usize) -> usize {
    if headers.contains("content-encoding") {
        return 0;
    }
    headers
        .get("content-length")
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map_or(0, |cl| usize::try_from(cl).unwrap_or(max).min(max))
}

// --- Env & Logger Bridges ---
pub fn env_rpc_service<
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
>(
    allowlist: I,
    lookup: F,
) -> WasmRpcService {
    let allowed: Arc<HashSet<String>> = Arc::new(allowlist.into_iter().map(Into::into).collect());
    let lookup = Arc::new(lookup);
    let get = {
        let (a, l) = (Arc::clone(&allowed), Arc::clone(&lookup));
        Arc::new(
            move |c: &WasmRpcCallerContext, key: &str| -> Result<Option<String>, String> {
                c.check_env_key(key)?;
                if !a.contains(key) {
                    return Err(format_capability_denial_with_source(
                        c.plugin_name(),
                        "env key",
                        key,
                        "allowed_env",
                        c.capability_source(),
                    ));
                }
                Ok(l(key))
            },
        )
    };
    let list = {
        let a = Arc::clone(&allowed);
        Arc::new(
            move |c: &WasmRpcCallerContext| -> Result<Vec<String>, String> {
                let mut ks: Vec<_> = a
                    .iter()
                    .filter(|k| c.is_env_key_allowed(k))
                    .cloned()
                    .collect();
                ks.sort();
                Ok(ks)
            },
        )
    };
    let (g1, l1) = (Arc::clone(&get), Arc::clone(&list));
    WasmRpcService::new_sync_with_context(SERVICE_ENV, move |c, m, p| match m {
        "get" => rpc_sync(&p, |r: EnvGetRequest| {
            Ok(EnvGetResponse {
                value: g1(c, &r.key)?,
            })
        }),
        "list" => rpc_sync(&p, |(): ()| Ok(EnvListResponse { keys: l1(c)? })),
        _ => Err(unknown_method(SERVICE_ENV, m)),
    })
    .with_typed_env(move |c, k| get(c, k), move |c| list(c))
}
pub fn env_rpc_service_from_map(
    allowlist: impl IntoIterator<Item = impl Into<String>>,
    values: HashMap<String, String>,
) -> WasmRpcService {
    env_rpc_service(allowlist, move |k| values.get(k).cloned())
}
pub fn env_rpc_service_process(
    allowlist: impl IntoIterator<Item = impl Into<String>>,
) -> WasmRpcService {
    env_rpc_service(allowlist, |k| std::env::var(k).ok())
}
pub fn logger_rpc_service_with_sink(
    sink: impl Fn(LogRpcRequest) + Send + Sync + 'static,
) -> WasmRpcService {
    let log = Arc::new(move |c: &WasmRpcCallerContext, mut e: LogRpcRequest| {
        if !c.is_host()
            && let Some(p) = c.plugin_name()
        {
            let gt = std::mem::replace(&mut e.target, p.to_owned());
            e.fields
                .retain(|(k, _)| k != "plugin" && k != "guest_target");
            if !gt.is_empty() {
                e.fields.push(("guest_target".into(), gt));
            }
            e.fields.push(("plugin".into(), p.to_owned()));
        }
        sink(e);
    });
    let l1 = Arc::clone(&log);
    WasmRpcService::new_sync_with_context(SERVICE_LOGGER, move |c, m, p| match m {
        "log" => rpc_sync(&p, |e: LogRpcRequest| {
            l1(c, e);
            Ok(())
        }),
        _ => Err(unknown_method(SERVICE_LOGGER, m)),
    })
    .with_typed_logger(move |c, e| log(c, e))
}
pub fn logger_rpc_service(logger: Arc<LoggerService>) -> WasmRpcService {
    logger_rpc_service_with_sink(move |e| {
        let (kind, level) = match e.level {
            LogRpcLevel::Error => (LoggerType::Error, LoggerLevel::Error.as_u8()),
            LogRpcLevel::Warn => (LoggerType::Warn, LoggerLevel::Warn.as_u8()),
            LogRpcLevel::Info => (LoggerType::Info, LoggerLevel::Info.as_u8()),
            LogRpcLevel::Debug => (LoggerType::Debug, LoggerLevel::Debug.as_u8()),
        };
        let bindings: BTreeMap<_, _> = e
            .fields
            .into_iter()
            .map(|(k, v)| (k, LogValue::String(v)))
            .collect();
        logger.log_with_bindings(
            kind,
            level,
            vec![LogValue::String(e.message)],
            &e.target,
            None,
            None,
            &bindings,
        );
    })
}

// --- Variables Bridge ---
pub const DEFAULT_VARIABLES_ENV_PREFIX: &str = "CORDIS_VAR_";
pub type VariablesProvider =
    Arc<dyn Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static>;
#[derive(Default)]
struct VariablesStoreInner {
    global: HashMap<String, String>,
    global_sorted: BTreeSet<String>,
    per_plugin: HashMap<String, HashMap<String, String>>,
    secrets: HashSet<String>,
    provider: Option<VariablesProvider>,
}
#[derive(Clone, Default)]
pub struct VariablesStore {
    inner: Arc<RwLock<VariablesStoreInner>>,
}
impl std::fmt::Debug for VariablesStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = read(&self.inner);
        let global: BTreeMap<_, _> = g
            .global
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str(),
                    if g.secrets.contains(k) {
                        "[REDACTED]"
                    } else {
                        v.as_str()
                    },
                )
            })
            .collect();
        let per: BTreeMap<_, BTreeMap<_, _>> = g
            .per_plugin
            .iter()
            .map(|(p, m)| {
                (
                    p.as_str(),
                    m.iter()
                        .map(|(k, v)| {
                            (
                                k.as_str(),
                                if g.secrets.contains(k) {
                                    "[REDACTED]"
                                } else {
                                    v.as_str()
                                },
                            )
                        })
                        .collect(),
                )
            })
            .collect();
        f.debug_struct("VariablesStore")
            .field("global", &global)
            .field("per_plugin", &per)
            .field("secret_keys_count", &g.secrets.len())
            .field("has_provider", &g.provider.is_some())
            .finish()
    }
}
impl VariablesStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_iter_env_prefix<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: Into<String>>(
        prefix: &str,
        iter: I,
    ) -> Self {
        let s = Self::new();
        for (k, v) in iter {
            if let Some(st) = k.as_ref().strip_prefix(prefix)
                && !st.is_empty()
            {
                s.set(st.to_ascii_lowercase(), v);
            }
        }
        s
    }
    pub fn load_env_prefix(&self, prefix: &str) -> usize {
        let mut n = 0;
        for (k, v) in std::env::vars() {
            if let Some(st) = k.strip_prefix(prefix)
                && !st.is_empty()
            {
                self.set(st.to_ascii_lowercase(), v);
                n += 1;
            }
        }
        n
    }
    pub fn from_env_prefix(prefix: &str) -> Self {
        Self::from_iter_env_prefix(prefix, std::env::vars())
    }
    pub fn set(&self, k: impl Into<String>, v: impl Into<String>) {
        let mut g = write(&self.inner);
        let i = &mut *g;
        match i.global.entry(k.into()) {
            Entry::Occupied(mut o) => *o.get_mut() = v.into(),
            Entry::Vacant(e) => {
                i.global_sorted.insert(e.key().clone());
                e.insert(v.into());
            }
        }
    }
    pub fn with_var(self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.set(k, v);
        self
    }
    pub fn mark_secret(&self, k: impl Into<String>) {
        write(&self.inner).secrets.insert(k.into());
    }
    pub fn set_secret(&self, k: impl Into<String>, v: impl Into<String>) {
        let k = k.into();
        self.mark_secret(k.clone());
        self.set(k, v);
    }
    pub fn with_secret(self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.set_secret(k, v);
        self
    }
    pub fn is_secret(&self, k: &str) -> bool {
        read(&self.inner).secrets.contains(k)
    }
    pub fn redacted_snapshot(&self, plugin: Option<&str>) -> BTreeMap<String, String> {
        let g = read(&self.inner);
        let red = |k: &String, v: &String| {
            if g.secrets.contains(k) {
                "[REDACTED]".into()
            } else {
                v.clone()
            }
        };
        let mut out: BTreeMap<_, _> = g
            .global
            .iter()
            .map(|(k, v)| (k.clone(), red(k, v)))
            .collect();
        if let Some(m) = plugin.and_then(|p| g.per_plugin.get(p)) {
            for (k, v) in m {
                out.insert(k.clone(), red(k, v));
            }
        }
        out
    }
    pub fn set_for_plugin(&self, p: impl Into<String>, k: impl Into<String>, v: impl Into<String>) {
        write(&self.inner)
            .per_plugin
            .entry(p.into())
            .or_default()
            .insert(k.into(), v.into());
    }
    pub fn with_plugin_var(
        self,
        p: impl Into<String>,
        k: impl Into<String>,
        v: impl Into<String>,
    ) -> Self {
        self.set_for_plugin(p, k, v);
        self
    }
    pub fn with_provider(
        self,
        f: impl Fn(Option<&str>, &str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        write(&self.inner).provider = Some(Arc::new(f));
        self
    }
    pub fn get(&self, plugin: Option<&str>, key: &str) -> Option<String> {
        let prov = {
            let g = read(&self.inner);
            if let Some(v) = plugin
                .and_then(|p| g.per_plugin.get(p))
                .and_then(|m| m.get(key))
            {
                return Some(v.clone());
            }
            if let Some(v) = g.global.get(key) {
                return Some(v.clone());
            }
            g.provider.clone()
        };
        prov.and_then(|cb| cb(plugin, key))
    }
    pub fn keys_for_plugin(&self, plugin: Option<&str>) -> Vec<String> {
        let g = read(&self.inner);
        let mut ks: Vec<_> = g.global_sorted.iter().cloned().collect();
        if let Some(m) = plugin
            .and_then(|p| g.per_plugin.get(p))
            .filter(|m| !m.is_empty())
        {
            let mut added = false;
            for k in m.keys() {
                if !g.global.contains_key(k) {
                    ks.push(k.clone());
                    added = true;
                }
            }
            if added {
                ks.sort();
            }
        }
        ks
    }
    pub fn keys_for_plugin_allowed(
        &self,
        plugin: Option<&str>,
        allowed: &HashSet<String>,
    ) -> Vec<String> {
        if allowed.is_empty() {
            return Vec::new();
        }
        let g = read(&self.inner);
        let scoped = plugin.and_then(|p| g.per_plugin.get(p));
        let mut out: Vec<_> = if allowed.len() <= g.global.len() + scoped.map_or(0, HashMap::len) {
            allowed
                .iter()
                .filter(|k| scoped.is_some_and(|m| m.contains_key(*k)) || g.global.contains_key(*k))
                .cloned()
                .collect()
        } else {
            let mut v: Vec<_> = g
                .global_sorted
                .iter()
                .filter(|k| allowed.contains(*k))
                .cloned()
                .collect();
            if let Some(m) = scoped {
                v.extend(
                    m.keys()
                        .filter(|k| !g.global.contains_key(*k) && allowed.contains(*k))
                        .cloned(),
                );
            }
            v
        };
        out.sort();
        out
    }
}
pub fn variables_rpc_service(store: VariablesStore) -> WasmRpcService {
    let s1 = store.clone();
    WasmRpcService::new_sync_with_context(SERVICE_VARIABLES, move |c, m, p| match m {
        "get" => rpc_sync(&p, |r: VariableGetRequest| {
            c.check_variable(&r.key)?;
            Ok(VariableGetResponse {
                value: s1.get(c.plugin_name(), &r.key),
            })
        }),
        "list_keys" => rpc_sync(&p, |(): ()| {
            let keys = match c.allowed_variables() {
                Some(a) => s1.keys_for_plugin_allowed(c.plugin_name(), a),
                None => s1.keys_for_plugin(c.plugin_name()),
            };
            Ok(VariableListKeysResponse { keys })
        }),
        _ => Err(unknown_method(SERVICE_VARIABLES, m)),
    })
    .with_typed_variables(store)
}

// --- ntex HTTP Bridge ---
#[cfg(feature = "ntex")]
pub mod ntex_http {
    use crate::abi::HttpRequestEnvelope;
    use crate::error::{WasmHostError, WasmTrapKind};
    use crate::loader::{WasmPluginHandle, WasmPluginHandleSlot};
    use cordis_core::Context;
    use cordis_core::lock::{read, write};
    use cordis_server::wasm::WasmHttpHandler;
    use cordis_server::{
        HttpError, HttpRoute, RouteOptions, RoutePath, Server, ServerError, WasmPluginHandler,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, RwLock};
    pub const HTTP_ROUTE_EVENT_PREFIX: &str = "http:route:";
    pub type WasmHttpErrorHook = Arc<dyn Fn(&WasmHostError, &str) + Send + Sync + 'static>;
    type SharedHook = Option<Arc<RwLock<Option<WasmHttpErrorHook>>>>;
    pub fn wasm_route_event_name(method: &str, path: &str) -> String {
        format!(
            "{HTTP_ROUTE_EVENT_PREFIX}{} {path}",
            method.to_ascii_uppercase()
        )
    }
    pub fn wasm_plugin_handler(ev: impl Into<String>, h: WasmPluginHandle) -> WasmPluginHandler {
        bytes_handler(ev, WasmPluginHandleSlot::with_handle(h), None, None)
    }
    fn unwrap_plugin_error(mut err: &WasmHostError) -> &WasmHostError {
        while let WasmHostError::Plugin { source, .. } = err {
            err = source;
        }
        err
    }
    fn plugin_handle_unavailable() -> ServerError {
        ServerError::Http(HttpError::new(503, Some("wasm plugin handle unavailable")))
    }
    fn map_err(err: WasmHostError, hook: &SharedHook, nid: &Option<Arc<AtomicU64>>) -> ServerError {
        let id = nid.as_ref().map_or_else(
            || "wasm-http".into(),
            |c| format!("wasm-http-{:016x}", c.fetch_add(1, Ordering::Relaxed) + 1),
        );
        if let Some(slot) = hook
            && let Some(h) = read(slot).clone()
        {
            h(&err, &id);
        }
        if matches!(
            unwrap_plugin_error(&err),
            WasmHostError::PayloadTooLarge { .. }
        ) {
            return ServerError::Http(HttpError::new(
                413,
                Some(format!(
                    "wasm plugin payload too large (correlation_id: {id})"
                )),
            ));
        }
        match err.trap_kind() {
            Some(WasmTrapKind::EpochInterrupted { .. }) => ServerError::Http(HttpError::new(
                504,
                Some(format!(
                    "wasm plugin execution timed out (correlation_id: {id})"
                )),
            )),
            Some(WasmTrapKind::OutOfFuel { .. } | WasmTrapKind::MemoryLimitExceeded { .. }) => {
                ServerError::Http(HttpError::new(
                    503,
                    Some(format!(
                        "wasm plugin resource limit exceeded (correlation_id: {id})"
                    )),
                ))
            }
            _ => ServerError::internal(format!("wasm plugin error (correlation_id: {id})")),
        }
    }
    fn bytes_handler(
        ev: impl Into<String>,
        slot: WasmPluginHandleSlot,
        hook: SharedHook,
        nid: Option<Arc<AtomicU64>>,
    ) -> WasmPluginHandler {
        let ev = Arc::<str>::from(ev.into());
        Arc::new(move |bytes: Vec<u8>| {
            let (slot, ev, hook, nid) = (slot.clone(), Arc::clone(&ev), hook.clone(), nid.clone());
            Box::pin(async move {
                let h = slot.get().ok_or_else(plugin_handle_unavailable)?;
                let res = match HttpRequestEnvelope::from_postcard(&bytes) {
                    Ok(req) => h
                        .call_http_request(&ev, &req)
                        .await
                        .and_then(|r| Ok(r.to_postcard()?)),
                    Err(e) => Err(e.into()),
                };
                res.map_err(|e| map_err(e, &hook, &nid))
            })
        })
    }
    fn typed_handler(
        ev: impl Into<String>,
        slot: WasmPluginHandleSlot,
        hook: SharedHook,
        nid: Option<Arc<AtomicU64>>,
    ) -> WasmHttpHandler {
        let ev = Arc::<str>::from(ev.into());
        Arc::new(move |req: HttpRequestEnvelope| {
            let (slot, ev, hook, nid) = (slot.clone(), Arc::clone(&ev), hook.clone(), nid.clone());
            Box::pin(async move {
                let h = slot.get().ok_or_else(plugin_handle_unavailable)?;
                h.call_http_request(&ev, &req)
                    .await
                    .map_err(|e| map_err(e, &hook, &nid))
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
            h: impl Fn(&WasmHostError, &str) + Send + Sync + 'static,
        ) -> Self {
            self.set_error_hook(h);
            self
        }
        pub fn set_error_hook(&self, h: impl Fn(&WasmHostError, &str) + Send + Sync + 'static) {
            *write(&self.error_hook) = Some(Arc::new(h));
        }
        pub fn handler(&self, ev: impl Into<String>, h: WasmPluginHandle) -> WasmPluginHandler {
            self.handler_from_slot(ev, WasmPluginHandleSlot::with_handle(h))
        }
        pub fn handler_from_slot(
            &self,
            ev: impl Into<String>,
            s: WasmPluginHandleSlot,
        ) -> WasmPluginHandler {
            bytes_handler(
                ev,
                s,
                Some(Arc::clone(&self.error_hook)),
                Some(Arc::clone(&self.next_error_id)),
            )
        }
        pub fn register_route(
            &self,
            ctx: &Context,
            method: &str,
            path: impl Into<RoutePath>,
            h: WasmPluginHandle,
            opts: RouteOptions,
        ) -> Result<Arc<HttpRoute>, ServerError> {
            let path = path.into();
            let ev = wasm_route_event_name(method, path.as_str());
            self.register_route_with_event(ctx, method, path, ev, h, opts)
        }
        pub fn register_route_with_event(
            &self,
            ctx: &Context,
            method: &str,
            path: impl Into<RoutePath>,
            ev: impl Into<String>,
            h: WasmPluginHandle,
            opts: RouteOptions,
        ) -> Result<Arc<HttpRoute>, ServerError> {
            self.register_route_from_slot(
                ctx,
                method,
                path,
                ev,
                WasmPluginHandleSlot::with_handle(h),
                opts,
            )
        }
        pub fn register_route_from_slot(
            &self,
            ctx: &Context,
            method: &str,
            path: impl Into<RoutePath>,
            ev: impl Into<String>,
            slot: WasmPluginHandleSlot,
            opts: RouteOptions,
        ) -> Result<Arc<HttpRoute>, ServerError> {
            let h = typed_handler(
                ev,
                slot,
                Some(Arc::clone(&self.error_hook)),
                Some(Arc::clone(&self.next_error_id)),
            );
            self.server
                .register_typed_wasm_route(ctx, method, path, h, opts)
        }
    }
}

// --- Server Route Registry & Bridge ---
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWasmRoute {
    pub route_id: u64,
    pub owner_id: Option<u64>,
    pub method: String,
    pub path: String,
    pub event_name: String,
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
    mount_targets: HashMap<u64, (Context, crate::loader::WasmPluginHandleSlot)>,
    #[cfg(feature = "ntex")]
    mounted: HashMap<u64, Arc<cordis_server::HttpRoute>>,
    #[cfg(feature = "ntex")]
    before_mount_hook: Option<BeforeMountHook>,
}
impl RouteRegistryInner {
    fn get_id(&self, m: &str, p: &str) -> Option<u64> {
        self.by_key.get(m)?.get(p).copied()
    }
    fn rm_key(&mut self, m: &str, p: &str) {
        if let Some(ps) = self.by_key.get_mut(m) {
            ps.remove(p);
            if ps.is_empty() {
                self.by_key.remove(m);
            }
        }
    }
    fn rm_route(&mut self, id: u64, rm_key: bool) -> Option<RegisteredWasmRoute> {
        #[cfg(feature = "ntex")]
        self.mount_targets.remove(&id);
        let r = self.by_id.remove(&id)?;
        if rm_key && self.get_id(&r.method, &r.path) == Some(id) {
            self.rm_key(&r.method, &r.path);
        }
        if let Some(oid) = r.owner_id
            && let Some(s) = self.by_owner.get_mut(&oid)
        {
            s.remove(&id);
            if s.is_empty() {
                self.by_owner.remove(&oid);
            }
        }
        Some(r)
    }
}
#[derive(Clone)]
pub struct ServerRouteRegistry {
    next_id: Arc<AtomicU64>,
    max_per_plugin: Option<usize>,
    max_global: usize,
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
            max_per_plugin: None,
            max_global: DEFAULT_MAX_GLOBAL_ROUTES,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }
    pub fn with_limits(max_per_plugin: usize, max_global: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_per_plugin: Some(max_per_plugin),
            max_global,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }
    #[cfg(feature = "ntex")]
    pub fn with_http_bridge(b: ntex_http::WasmHttpBridge) -> Self {
        let r = Self::new();
        let _ = r.attach_http_bridge(b);
        r
    }
    #[cfg(feature = "ntex")]
    pub fn with_default_route_options(self, o: cordis_server::RouteOptions) -> Self {
        write(&self.inner).default_route_options = o;
        self
    }
    #[cfg(feature = "ntex")]
    fn record_mounted(&self, bid: u64, rid: u64, live: Arc<cordis_server::HttpRoute>) {
        let early = {
            let mut g = write(&self.inner);
            if g.by_id.contains_key(&rid)
                && g.http_bridge.as_ref().is_some_and(|(id, _)| *id == bid)
            {
                g.mounted.insert(rid, live);
                None
            } else {
                Some(live)
            }
        };
        if let Some(r) = early {
            r.dispose();
        }
    }
    #[cfg(feature = "ntex")]
    pub fn attach_http_bridge(&self, bridge: ntex_http::WasmHttpBridge) -> Result<u64, String> {
        let bid = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (old, pending, opts) = {
            let mut g = write(&self.inner);
            g.http_bridge = Some((bid, bridge.clone()));
            let old: Vec<_> = g.mounted.drain().map(|(_, r)| r).collect();
            let opts = g.default_route_options.clone();
            let pending: Vec<_> = g
                .mount_targets
                .iter()
                .filter_map(|(&rid, (ctx, slot))| {
                    let r = g.by_id.get(&rid)?;
                    Some((
                        rid,
                        r.method.clone(),
                        r.path.clone(),
                        r.event_name.clone(),
                        ctx.clone(),
                        slot.clone(),
                    ))
                })
                .collect();
            (old, pending, opts)
        };
        for r in old {
            r.dispose();
        }
        for (rid, m, p, ev, ctx, slot) in pending {
            let res = self
                .run_before_mount()
                .map_err(cordis_server::ServerError::internal)
                .and_then(|()| {
                    bridge.register_route_from_slot(
                        &ctx,
                        &m,
                        p.as_str(),
                        ev.as_str(),
                        slot,
                        opts.clone(),
                    )
                });
            match res {
                Ok(live) => self.record_mounted(bid, rid, live),
                Err(e) => {
                    self.detach_http_bridge_if(bid);
                    return Err(format!("failed to mount live HTTP route \"{m} {p}\": {e}"));
                }
            }
        }
        Ok(bid)
    }
    #[cfg(feature = "ntex")]
    fn detach_inner(&self, expected: Option<u64>) -> usize {
        let mounted: Vec<_> = {
            let mut g = write(&self.inner);
            if let Some(bid) = expected
                && !g.http_bridge.as_ref().is_some_and(|(id, _)| *id == bid)
            {
                return 0;
            }
            g.http_bridge = None;
            g.mounted.drain().map(|(_, r)| r).collect()
        };
        let n = mounted.len();
        for r in mounted {
            r.dispose();
        }
        n
    }
    #[cfg(feature = "ntex")]
    pub fn detach_http_bridge(&self) -> usize {
        self.detach_inner(None)
    }
    #[cfg(feature = "ntex")]
    pub fn detach_http_bridge_if(&self, bid: u64) -> usize {
        self.detach_inner(Some(bid))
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
    pub fn set_before_mount_hook(&self, h: Option<BeforeMountHook>) {
        write(&self.inner).before_mount_hook = h;
    }
    #[cfg(feature = "ntex")]
    fn run_before_mount(&self) -> Result<(), String> {
        let h = read(&self.inner).before_mount_hook.clone();
        if let Some(h) = h {
            h()?;
        }
        Ok(())
    }
    fn ensure_owner_teardown(&self, caller: &WasmRpcCallerContext) -> Result<(), String> {
        let (Some(oid), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        if !write(&self.inner).hooked_owners.insert(oid) {
            return Ok(());
        }
        let reg = self.clone();
        if let Err(e) = ctx.effect(
            move || {
                let reg = reg.clone();
                Ok(EffectOutput::sync(move || {
                    reg.unregister_owner(oid);
                    Ok(())
                }))
            },
            Some("wasm:server:routes"),
        ) {
            write(&self.inner).hooked_owners.remove(&oid);
            return Err(format!("failed to bind route cleanup to plugin fiber: {e}"));
        }
        Ok(())
    }
    pub fn register(
        &self,
        method: impl Into<String>,
        path: impl Into<String>,
        ev: impl Into<String>,
    ) -> u64 {
        let rid = self.next_id.fetch_add(1, Ordering::Relaxed);
        let r = RegisteredWasmRoute {
            route_id: rid,
            owner_id: None,
            method: method.into().to_ascii_uppercase(),
            path: path.into(),
            event_name: ev.into(),
        };
        #[cfg(feature = "ntex")]
        let replaced;
        {
            let mut g = write(&self.inner);
            #[cfg(feature = "ntex")]
            let mut prev = None;
            if let Some(pid) = g
                .by_key
                .entry(r.method.clone())
                .or_default()
                .insert(r.path.clone(), rid)
            {
                #[cfg(feature = "ntex")]
                {
                    prev = g.mounted.remove(&pid);
                }
                g.rm_route(pid, false);
            }
            g.by_id.insert(rid, r);
            #[cfg(feature = "ntex")]
            {
                replaced = prev;
            }
        }
        #[cfg(feature = "ntex")]
        if let Some(r) = replaced {
            r.dispose();
        }
        rid
    }
    pub fn register_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        method: impl Into<String>,
        path: impl Into<String>,
        ev: impl Into<String>,
    ) -> Result<u64, String> {
        let (method, path, ev, oid) = (
            method.into().to_ascii_uppercase(),
            path.into(),
            ev.into(),
            caller.owner_id(),
        );
        self.ensure_owner_teardown(caller)?;
        #[cfg(feature = "ntex")]
        let (replaced, bridge_opt, opts);
        let rid = {
            let mut g = write(&self.inner);
            let rep = g.get_id(&method, &path);
            if let Some(eid) = rep
                && let Some(ex) = g.by_id.get(&eid)
                && oid.is_some()
                && ex.owner_id != oid
            {
                return Err(format!(
                    "permission denied: route \"{method} {path}\" is already owned by another plugin"
                ));
            }
            if rep.is_none() {
                if g.by_id.len() >= self.max_global {
                    return Err(format!(
                        "route limit exceeded: global max {} routes reached",
                        self.max_global
                    ));
                }
                if let Some(o) = oid {
                    let cap = self
                        .max_per_plugin
                        .map_or(caller.max_routes_per_plugin(), |c| {
                            c.min(caller.max_routes_per_plugin())
                        });
                    if g.by_owner.get(&o).map_or(0, HashSet::len) >= cap {
                        return Err(format!(
                            "route limit exceeded: max {cap} routes allowed per plugin"
                        ));
                    }
                }
            }
            let rid = self.next_id.fetch_add(1, Ordering::Relaxed);
            #[cfg(feature = "ntex")]
            let mut prev = None;
            if let Some(pid) = rep {
                #[cfg(feature = "ntex")]
                {
                    prev = g.mounted.remove(&pid);
                }
                g.rm_route(pid, false);
            }
            g.by_key
                .entry(method.clone())
                .or_default()
                .insert(path.clone(), rid);
            g.by_id.insert(
                rid,
                RegisteredWasmRoute {
                    route_id: rid,
                    owner_id: oid,
                    method: method.clone(),
                    path: path.clone(),
                    event_name: ev.clone(),
                },
            );
            if let Some(o) = oid {
                g.by_owner.entry(o).or_default().insert(rid);
            }
            #[cfg(feature = "ntex")]
            {
                if let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle()) {
                    g.mount_targets.insert(rid, (ctx.clone(), slot.clone()));
                }
                replaced = prev;
                bridge_opt = g.http_bridge.clone();
                opts = g.default_route_options.clone();
            }
            rid
        };
        #[cfg(feature = "ntex")]
        if let Some(r) = replaced {
            r.dispose();
        }
        #[cfg(feature = "ntex")]
        if let Some((bid, ref b)) = bridge_opt
            && let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle())
        {
            let res = self
                .run_before_mount()
                .map_err(cordis_server::ServerError::internal)
                .and_then(|()| {
                    b.register_route_from_slot(
                        ctx,
                        &method,
                        path.as_str(),
                        ev.as_str(),
                        slot.clone(),
                        opts,
                    )
                });
            match res {
                Ok(live) => self.record_mounted(bid, rid, live),
                Err(e) => {
                    let orph = {
                        let mut g = write(&self.inner);
                        let m = g.mounted.remove(&rid);
                        g.rm_route(rid, true);
                        m
                    };
                    if let Some(r) = orph {
                        r.dispose();
                    }
                    return Err(format!("failed to mount live HTTP route: {e}"));
                }
            }
        }
        Ok(rid)
    }
    pub fn unregister(&self, rid: u64) -> bool {
        self.unregister_for_caller(&WasmRpcCallerContext::host(), rid)
            .unwrap_or(false)
    }
    pub fn unregister_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        rid: u64,
    ) -> Result<bool, String> {
        #[cfg(feature = "ntex")]
        let mounted;
        {
            let mut g = write(&self.inner);
            let Some(r) = g.by_id.get(&rid) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && r.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: route {rid} is owned by another plugin"
                ));
            }
            #[cfg(feature = "ntex")]
            {
                mounted = g.mounted.remove(&rid);
            }
            g.rm_route(rid, true);
        }
        #[cfg(feature = "ntex")]
        if let Some(r) = mounted {
            r.dispose();
        }
        Ok(true)
    }
    pub fn unregister_owner(&self, oid: u64) -> usize {
        #[cfg(feature = "ntex")]
        let mut mounted = Vec::new();
        let n = {
            let mut g = write(&self.inner);
            g.hooked_owners.remove(&oid);
            let Some(ids) = g.by_owner.remove(&oid) else {
                return 0;
            };
            let mut n = 0;
            for rid in ids {
                if let Some(r) = g.by_id.remove(&rid) {
                    g.rm_key(&r.method, &r.path);
                    n += 1;
                }
                #[cfg(feature = "ntex")]
                {
                    g.mount_targets.remove(&rid);
                    if let Some(r) = g.mounted.remove(&rid) {
                        mounted.push(r);
                    }
                }
            }
            n
        };
        #[cfg(feature = "ntex")]
        for r in mounted {
            r.dispose();
        }
        n
    }
    pub fn owner_route_count(&self, oid: u64) -> usize {
        read(&self.inner).by_owner.get(&oid).map_or(0, HashSet::len)
    }
    pub fn lookup(&self, method: &str, path: &str) -> Option<RegisteredWasmRoute> {
        let g = read(&self.inner);
        let id = if !method.bytes().any(|b| b.is_ascii_lowercase()) {
            g.get_id(method, path)?
        } else {
            g.get_id(&method.to_ascii_uppercase(), path)?
        };
        g.by_id.get(&id).cloned()
    }
    pub fn len(&self) -> usize {
        read(&self.inner).by_id.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub async fn dispatch(
        &self,
        h: &WasmPluginHandle,
        req: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let Some(r) = self.lookup(&req.method, &req.path) else {
            return Ok(HttpResponseEnvelope::new(404, b"route not found".to_vec()));
        };
        h.call_http_request(&r.event_name, req).await
    }
    pub(crate) fn register_validated_for_caller(
        &self,
        c: &WasmRpcCallerContext,
        m: String,
        p: String,
        ev: String,
    ) -> Result<u64, String> {
        if m.trim().is_empty() || p.trim().is_empty() || ev.trim().is_empty() {
            return Err("route method, path, and event_name must be non-empty".into());
        }
        self.register_for_caller(c, m, p, ev)
    }
}
pub fn server_rpc_service(registry: ServerRouteRegistry) -> WasmRpcService {
    let r1 = registry.clone();
    WasmRpcService::new_sync_with_context(SERVICE_SERVER, move |c, m, p| match m {
        "register_route" => rpc_sync(&p, |r: RegisterRouteRequest| {
            Ok(RegisterRouteResponse {
                route_id: r1.register_validated_for_caller(c, r.method, r.path, r.event_name)?,
            })
        }),
        "unregister_route" => rpc_sync(&p, |r: UnregisterRouteRequest| {
            Ok(UnregisterRouteResponse {
                removed: r1.unregister_for_caller(c, r.route_id)?,
            })
        }),
        _ => Err(unknown_method(SERVICE_SERVER, m)),
    })
    .with_typed_server(registry)
}
#[cfg(feature = "ntex")]
pub fn server_rpc_service_with_bridge(bridge: ntex_http::WasmHttpBridge) -> WasmRpcService {
    server_rpc_service(ServerRouteRegistry::with_http_bridge(bridge))
}

// --- Timer Bridge ---
struct OwnedTimer {
    owner_id: Option<u64>,
    name: Option<String>,
    scoped_name: Option<String>,
    handle: Option<TimerHandle>,
    _abort: Option<AbortSubscription>,
}
impl OwnedTimer {
    fn dispose(self) {
        if let Some(h) = self.handle {
            h.dispose();
        }
        drop(self._abort);
    }
}
#[derive(Default)]
struct TimerRegistryInner {
    by_id: HashMap<u64, OwnedTimer>,
    by_owner: HashMap<u64, HashSet<u64>>,
    named: HashMap<Option<u64>, HashMap<String, u64>>,
}
impl TimerRegistryInner {
    fn rm(&mut self, id: u64) -> Option<OwnedTimer> {
        let e = self.by_id.remove(&id)?;
        if let Some(oid) = e.owner_id
            && let Some(s) = self.by_owner.get_mut(&oid)
        {
            s.remove(&id);
            if s.is_empty() {
                self.by_owner.remove(&oid);
            }
        }
        if let Some(ref n) = e.name
            && let Some(m) = self.named.get_mut(&e.owner_id)
        {
            if m.get(n).copied() == Some(id) {
                m.remove(n);
            }
            if m.is_empty() {
                self.named.remove(&e.owner_id);
            }
        }
        Some(e)
    }
}
struct TimerRegistryState {
    next_id: AtomicU64,
    max_global: usize,
    inner: Mutex<TimerRegistryInner>,
}
struct TimeoutCleanupGuard(Arc<TimerRegistryState>, u64, bool);
impl TimeoutCleanupGuard {
    fn finish(&mut self) {
        if self.2 {
            self.2 = false;
            self.0.rm_fired(self.1);
        }
    }
}
impl Drop for TimeoutCleanupGuard {
    fn drop(&mut self) {
        self.finish();
    }
}
fn map_timer_info(name: String, timer_id: u64, i: HostNamedTimerInfo) -> NamedTimerInfo {
    let kind = match i.kind {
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
        next_run_utc_ms: i.next_run_utc_ms,
        paused: i.paused,
        last_run_utc_ms: i.last_run_utc_ms,
        run_count: i.run_count,
        skipped_count: i.skipped_count,
        running: i.running,
    }
}
impl TimerRegistryState {
    fn lock(&self) -> std::sync::MutexGuard<'_, TimerRegistryInner> {
        lock(&self.inner)
    }
    fn check(&self, g: &TimerRegistryInner, c: &WasmRpcCallerContext) -> Result<(), String> {
        if g.by_id.len() >= self.max_global {
            return Err(format!(
                "timer limit exceeded: global max {} active timers reached",
                self.max_global
            ));
        }
        if let Some(oid) = c.owner_id()
            && g.by_owner.get(&oid).map_or(0, HashSet::len) >= c.max_active_timers()
        {
            return Err(format!(
                "timer limit exceeded: max {} active timers allowed per plugin",
                c.max_active_timers()
            ));
        }
        Ok(())
    }
    fn insert(
        &self,
        g: &mut TimerRegistryInner,
        oid: Option<u64>,
        name: Option<String>,
        scoped: Option<String>,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        g.by_id.insert(
            id,
            OwnedTimer {
                owner_id: oid,
                name: name.clone(),
                scoped_name: scoped,
                handle: None,
                _abort: None,
            },
        );
        if let Some(o) = oid {
            g.by_owner.entry(o).or_default().insert(id);
        }
        if let Some(n) = name {
            g.named.entry(oid).or_default().insert(n, id);
        }
        id
    }
    fn reserve(&self, c: &WasmRpcCallerContext) -> Result<u64, String> {
        let mut g = self.lock();
        self.check(&g, c)?;
        Ok(self.insert(&mut g, c.owner_id(), None, None))
    }
    fn reserve_named(
        &self,
        c: &WasmRpcCallerContext,
        name: String,
        pol: ConflictPolicy,
    ) -> Result<(u64, String, Option<OwnedTimer>), String> {
        let oid = c.owner_id();
        let mut g = self.lock();
        let rep = if let Some(old) = g.named.get(&oid).and_then(|m| m.get(&name)).copied() {
            match pol {
                ConflictPolicy::Reject => {
                    return Err(format!("named timer '{name}' already exists"));
                }
                ConflictPolicy::Replace => g.rm(old),
            }
        } else {
            self.check(&g, c)?;
            None
        };
        let id = self.insert(&mut g, oid, Some(name), None);
        let scoped = format!("w:{id}");
        if let Some(e) = g.by_id.get_mut(&id) {
            e.scoped_name = Some(scoped.clone());
        }
        Ok((id, scoped, rep))
    }
    fn attach(&self, id: u64, h: TimerHandle, sub: Option<AbortSubscription>) {
        let early = {
            let mut g = self.lock();
            if let Some(e) = g.by_id.get_mut(&id) {
                e.handle = Some(h);
                e._abort = sub;
                None
            } else {
                Some((h, sub))
            }
        };
        if let Some((h, s)) = early {
            drop(s);
            h.dispose();
        }
    }
    fn rm_fired(&self, id: u64) {
        let _ = self.lock().rm(id);
    }
    fn lookup_named(&self, c: &WasmRpcCallerContext, n: &str) -> Option<(u64, String)> {
        let g = self.lock();
        let id = *g.named.get(&c.owner_id())?.get(n)?;
        Some((id, g.by_id.get(&id)?.scoped_name.clone()?))
    }
    fn list_named(&self, c: &WasmRpcCallerContext) -> Vec<(String, u64, String)> {
        let g = self.lock();
        g.named.get(&c.owner_id()).map_or_else(Vec::new, |m| {
            m.iter()
                .filter_map(|(n, &id)| {
                    Some((n.clone(), id, g.by_id.get(&id)?.scoped_name.clone()?))
                })
                .collect()
        })
    }
    fn prune_attached(&self, id: u64) {
        let rm = {
            let mut g = self.lock();
            g.by_id
                .get(&id)
                .is_some_and(|e| e.handle.is_some())
                .then(|| g.rm(id))
                .flatten()
        };
        drop(rm);
    }
    fn cancel(&self, c: &WasmRpcCallerContext, id: u64) -> Result<bool, String> {
        let rm = {
            let mut g = self.lock();
            let Some(e) = g.by_id.get(&id) else {
                return Ok(false);
            };
            if c.owner_id().is_some() && e.owner_id != c.owner_id() {
                return Err(format!(
                    "permission denied: timer {id} is owned by another plugin"
                ));
            }
            g.rm(id)
        };
        if let Some(e) = rm {
            e.dispose();
        }
        Ok(true)
    }
    fn cancel_named(&self, c: &WasmRpcCallerContext, n: &str) -> bool {
        let rm = {
            let mut g = self.lock();
            let Some(&id) = g.named.get(&c.owner_id()).and_then(|m| m.get(n)) else {
                return false;
            };
            g.rm(id)
        };
        rm.map(|e| e.dispose()).is_some()
    }
    fn clear_all(&self) {
        let mut g = self.lock();
        g.by_owner.clear();
        g.named.clear();
        let entries = std::mem::take(&mut g.by_id);
        drop(g);
        drop(entries);
    }
}
#[derive(Clone)]
pub(crate) struct TimerBridgeCore {
    ctx: Context,
    base: Arc<TimerService>,
    state: Arc<TimerRegistryState>,
}
impl TimerBridgeCore {
    fn scoped(&self, c: &WasmRpcCallerContext) -> Result<TimerService, String> {
        let t = c.ctx().map_or_else(
            || (*self.base).clone(),
            |cc| {
                TimerService::from_scoped(&Scoped::new(
                    Arc::clone(&self.base),
                    self.ctx.clone(),
                    cc.clone(),
                    cc.clone(),
                ))
            },
        );
        (!t.is_disposed())
            .then_some(t)
            .ok_or_else(|| "timer scope has been disposed".into())
    }
    fn attach(&self, c: &WasmRpcCallerContext, id: u64, h: TimerHandle) {
        let sub = c.ctx().map(|cc| {
            let s = Arc::clone(&self.state);
            cc.fiber().signal().on_abort_scoped(move || s.rm_fired(id))
        });
        self.state.attach(id, h, sub);
    }
    fn check_iv(c: &WasmRpcCallerContext, ms: u64) -> Result<(), String> {
        if ms < c.min_timer_interval_ms() {
            return Err(format!(
                "timer interval {ms}ms is below minimum allowed {}ms",
                c.min_timer_interval_ms()
            ));
        }
        Ok(())
    }
    pub(crate) fn schedule(
        &self,
        c: &WasmRpcCallerContext,
        req: ScheduleTimerRequest,
    ) -> Result<u64, String> {
        let timer = self.scoped(c)?;
        c.check_event_capability(&req.event_name)?;
        let hops = c.next_event_hops(&req.event_name)?;
        if req.repeat {
            Self::check_iv(c, req.delay_ms)?;
        }
        let id = self.state.reserve(c)?;
        let (delay, ctx, env) = (
            Duration::from_millis(req.delay_ms),
            self.ctx.clone(),
            WasmEventEnvelope {
                event_name: req.event_name,
                payload: req.payload,
                hops,
            },
        );
        let h = if req.repeat {
            timer.interval_cb(delay, move || {
                let _ = ctx.events().emit::<WasmEvent>(&env);
            })
        } else {
            let s = Arc::clone(&self.state);
            timer.timeout_cb(delay, move || {
                s.rm_fired(id);
                let _ = ctx.events().emit::<WasmEvent>(&env);
            })
        };
        self.attach(c, id, h);
        Ok(id)
    }
    pub(crate) fn cancel(&self, c: &WasmRpcCallerContext, id: u64) -> Result<bool, String> {
        self.state.cancel(c, id)
    }
    pub(crate) fn cancel_named(&self, c: &WasmRpcCallerContext, n: &str) -> Result<bool, String> {
        Ok(self.state.cancel_named(c, n))
    }
    pub(crate) fn schedule_cron(
        &self,
        c: &WasmRpcCallerContext,
        req: ScheduleCronRequest,
    ) -> Result<u64, String> {
        let timer = self.scoped(c)?;
        c.check_event_capability(&req.event_name)?;
        let hops = c.next_event_hops(&req.event_name)?;
        let sched = CronSchedule::parse_with_offset(&req.expression, req.utc_offset_secs)
            .map_err(|e| format!("invalid cron expression: {e}"))?;
        let id = self.state.reserve(c)?;
        let (ctx, env) = (
            self.ctx.clone(),
            WasmEventEnvelope {
                event_name: req.event_name,
                payload: req.payload,
                hops,
            },
        );
        let h = timer.cron_cb(&sched, move || {
            let _ = ctx.events().emit::<WasmEvent>(&env);
        });
        self.attach(c, id, h);
        Ok(id)
    }
    pub(crate) fn schedule_named(
        &self,
        c: &WasmRpcCallerContext,
        req: ScheduleNamedTimerRequest,
    ) -> Result<u64, String> {
        if req.name.is_empty() {
            return Err("timer name must not be empty".into());
        }
        let timer = self.scoped(c)?;
        c.check_event_capability(&req.event_name)?;
        let hops = c.next_event_hops(&req.event_name)?;
        enum P {
            T(Duration),
            I(Duration),
            C(CronSchedule),
        }
        let parsed = match req.kind {
            NamedTimerKind::Timeout { delay_ms } => P::T(Duration::from_millis(delay_ms)),
            NamedTimerKind::Interval { delay_ms } => {
                Self::check_iv(c, delay_ms)?;
                P::I(Duration::from_millis(delay_ms))
            }
            NamedTimerKind::Cron {
                expression,
                utc_offset_secs,
            } => P::C(
                CronSchedule::parse_with_offset(&expression, utc_offset_secs)
                    .map_err(|e| format!("invalid cron expression: {e}"))?,
            ),
        };
        let (id, scoped, rep) = self.state.reserve_named(c, req.name, req.policy)?;
        if let Some(old) = rep {
            old.dispose();
        }
        let (ctx, env, pol) = (
            self.ctx.clone(),
            WasmEventEnvelope {
                event_name: req.event_name,
                payload: req.payload,
                hops,
            },
            cordis_timer::ConflictPolicy::Replace,
        );
        let res = match parsed {
            P::T(d) => {
                let mut g = TimeoutCleanupGuard(Arc::clone(&self.state), id, true);
                timer.named_timeout_cb(scoped, d, pol, move || {
                    g.finish();
                    let _ = ctx.events().emit::<WasmEvent>(&env);
                })
            }
            P::I(d) => timer.named_interval_cb(scoped, d, pol, move || {
                let _ = ctx.events().emit::<WasmEvent>(&env);
            }),
            P::C(s) => timer.named_cron_cb(scoped, s, pol, move || {
                let _ = ctx.events().emit::<WasmEvent>(&env);
            }),
        };
        match res {
            Ok(h) => {
                self.attach(c, id, h);
                Ok(id)
            }
            Err(e) => {
                self.state.rm_fired(id);
                Err(e.to_string())
            }
        }
    }
    pub(crate) fn toggle_named(
        &self,
        c: &WasmRpcCallerContext,
        name: &str,
        pause: bool,
    ) -> Result<bool, String> {
        let Some((id, sc)) = self.state.lookup_named(c, name) else {
            return Ok(false);
        };
        let ok = if pause {
            self.base.pause_named_timer(&sc)
        } else {
            self.base.resume_named_timer(&sc)
        };
        if !ok {
            self.state.prune_attached(id);
        }
        Ok(ok)
    }
    pub(crate) fn get_named(
        &self,
        c: &WasmRpcCallerContext,
        name: String,
    ) -> Result<Option<NamedTimerInfo>, String> {
        let Some((id, sc)) = self.state.lookup_named(c, &name) else {
            return Ok(None);
        };
        match self.base.get_named_timer(&sc) {
            Some(i) => Ok(Some(map_timer_info(name, id, i))),
            None => {
                self.state.prune_attached(id);
                Ok(None)
            }
        }
    }
    pub(crate) fn list_named(
        &self,
        c: &WasmRpcCallerContext,
    ) -> Result<Vec<NamedTimerInfo>, String> {
        let mut out = Vec::new();
        for (n, id, sc) in self.state.list_named(c) {
            match self.base.get_named_timer(&sc) {
                Some(i) => out.push(map_timer_info(n, id, i)),
                None => self.state.prune_attached(id),
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
}
pub fn timer_rpc_service(ctx: Context) -> WasmRpcService {
    timer_rpc_service_with_global_limit(ctx, DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS)
}
pub fn timer_rpc_service_with_global_limit(ctx: Context, max_global: usize) -> WasmRpcService {
    let state = Arc::new(TimerRegistryState {
        next_id: AtomicU64::new(1),
        max_global,
        inner: Mutex::new(TimerRegistryInner::default()),
    });
    let s = Arc::clone(&state);
    ctx.fiber().signal().on_abort(move || s.clear_all());
    let core = TimerBridgeCore {
        base: Arc::new(TimerService::for_context(&ctx)),
        ctx,
        state,
    };
    let rpc = core.clone();
    WasmRpcService::new_sync_with_context(SERVICE_TIMER, move |c, m, p| match m {
        "schedule" => rpc_sync(&p, |r: ScheduleTimerRequest| {
            Ok(ScheduleTimerResponse {
                timer_id: rpc.schedule(c, r)?,
            })
        }),
        "cancel" => rpc_sync(&p, |r: CancelTimerRequest| {
            Ok(CancelTimerResponse {
                cancelled: rpc.state.cancel(c, r.timer_id)?,
            })
        }),
        "schedule_cron" => rpc_sync(&p, |r: ScheduleCronRequest| {
            Ok(ScheduleTimerResponse {
                timer_id: rpc.schedule_cron(c, r)?,
            })
        }),
        "schedule_named" => rpc_sync(&p, |r: ScheduleNamedTimerRequest| {
            Ok(ScheduleTimerResponse {
                timer_id: rpc.schedule_named(c, r)?,
            })
        }),
        "pause_named" => rpc_sync(&p, |r: NamedTimerRequest| {
            Ok(PauseNamedTimerResponse {
                paused: rpc.toggle_named(c, &r.name, true)?,
            })
        }),
        "resume_named" => rpc_sync(&p, |r: NamedTimerRequest| {
            Ok(ResumeNamedTimerResponse {
                resumed: rpc.toggle_named(c, &r.name, false)?,
            })
        }),
        "cancel_named" => rpc_sync(&p, |r: NamedTimerRequest| {
            Ok(CancelTimerResponse {
                cancelled: rpc.state.cancel_named(c, &r.name),
            })
        }),
        "get_named" => rpc_sync(&p, |r: NamedTimerRequest| {
            Ok(GetNamedTimerResponse {
                info: rpc.get_named(c, r.name)?,
            })
        }),
        "list_named" => rpc_sync(&p, |(): ()| {
            Ok(ListNamedTimersResponse {
                timers: rpc.list_named(c)?,
            })
        }),
        _ => Err(unknown_method(SERVICE_TIMER, m)),
    })
    .with_typed_timer(core)
}

// --- KV Storage Bridge & Signed Snapshots ---
pub const DEFAULT_MAX_KV_STORES: usize = 256;
pub const DEFAULT_MAX_KV_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
pub const KV_SNAPSHOT_ENVELOPE_VERSION: u16 = 1;
pub const KV_SNAPSHOT_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:kv-snapshot:v1";
const KV_SNAPSHOT_DIGEST_DOMAIN: &[u8] = b"cordis:wasm:kv-snapshot-envelope:v1\0";
const KV_SNAPSHOT_V2_MAGIC: &[u8] = &[0x00, b'C', b'K', b'V', 2];
fn now_utc_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvStoreLimits {
    pub max_stores: usize,
    pub max_entries_per_store: usize,
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
    pub max_total_bytes_per_store: usize,
    pub max_snapshot_bytes: usize,
}
impl Default for KvStoreLimits {
    fn default() -> Self {
        Self {
            max_stores: DEFAULT_MAX_KV_STORES,
            max_entries_per_store: 10_000,
            max_key_bytes: 1024,
            max_value_bytes: 1024 * 1024,
            max_total_bytes_per_store: 16 * 1024 * 1024,
            max_snapshot_bytes: DEFAULT_MAX_KV_SNAPSHOT_BYTES,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct KvEntry {
    pub value: Vec<u8>,
    pub expires_at_ms: Option<u64>,
    pub version: u64,
}
impl KvEntry {
    #[inline]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|e| now_ms >= e)
    }
}
#[derive(Default)]
#[doc(hidden)]
pub struct KvBucket {
    #[doc(hidden)]
    pub entries: HashMap<String, KvEntry>,
    #[doc(hidden)]
    pub sorted_keys: BTreeSet<String>,
    #[doc(hidden)]
    pub total_bytes: usize,
    expiry_queue: BinaryHeap<Reverse<(u64, u64, String)>>,
    next_version: u64,
    removed: bool,
}
impl KvBucket {
    fn alloc_ver(&mut self) -> u64 {
        self.next_version = self.next_version.saturating_add(1).max(1);
        self.next_version
    }
    fn push_expiry(&mut self, expires_at_ms: u64, version: u64, key: String) {
        self.expiry_queue
            .push(Reverse((expires_at_ms, version, key)));
        if self.expiry_queue.len() > self.entries.len().saturating_mul(4).max(1024) {
            let entries = &self.entries;
            self.expiry_queue.retain(|Reverse((exp, ver, k))| {
                entries
                    .get(k)
                    .is_some_and(|e| e.version == *ver && e.expires_at_ms == Some(*exp))
            });
        }
    }
    fn evict(&mut self, now: u64) {
        let mut rm = 0usize;
        while let Some(&Reverse((expires_at_ms, _, _))) = self.expiry_queue.peek() {
            if expires_at_ms > now {
                break;
            }
            let Some(Reverse((exp, version, key))) = self.expiry_queue.pop() else {
                break;
            };
            let is_current = self
                .entries
                .get(&key)
                .is_some_and(|e| e.version == version && e.expires_at_ms == Some(exp));
            if is_current && let Some(old) = self.entries.remove(&key) {
                self.sorted_keys.remove(&key);
                rm = rm.saturating_add(key.len() + old.value.len());
            }
        }
        self.total_bytes = self.total_bytes.saturating_sub(rm);
        if self.entries.is_empty() {
            self.expiry_queue.clear();
        }
    }
    fn remove_key(&mut self, k: &str) -> Option<KvEntry> {
        let old = self.entries.remove(k)?;
        self.sorted_keys.remove(k);
        self.total_bytes = self.total_bytes.saturating_sub(k.len() + old.value.len());
        if self.entries.is_empty() {
            self.expiry_queue.clear();
        }
        Some(old)
    }
    fn upsert(
        &mut self,
        store: &str,
        key: String,
        value: Vec<u8>,
        exp: Option<u64>,
        now: u64,
        lim: &KvStoreLimits,
    ) -> Result<u64, String> {
        let nb = key.len().saturating_add(value.len());
        let evict = match self.entries.get(&key) {
            Some(ex) => {
                self.total_bytes
                    .saturating_sub(key.len() + ex.value.len())
                    .saturating_add(nb)
                    > lim.max_total_bytes_per_store
            }
            None => {
                self.entries.len() >= lim.max_entries_per_store
                    || self.total_bytes.saturating_add(nb) > lim.max_total_bytes_per_store
            }
        };
        if evict {
            self.evict(now);
        }
        let (len, ver) = (
            self.entries.len(),
            self.next_version.saturating_add(1).max(1),
        );
        let expiry_key = match self.entries.entry(key) {
            Entry::Occupied(mut o) => {
                let proj = self
                    .total_bytes
                    .saturating_sub(o.key().len() + o.get().value.len())
                    .saturating_add(nb);
                if proj > lim.max_total_bytes_per_store {
                    return Err(format!(
                        "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                        lim.max_total_bytes_per_store
                    ));
                }
                self.total_bytes = proj;
                self.next_version = ver;
                *o.get_mut() = KvEntry {
                    value,
                    expires_at_ms: exp,
                    version: ver,
                };
                exp.map(|e| (e, o.key().clone()))
            }
            Entry::Vacant(v) => {
                if len >= lim.max_entries_per_store {
                    return Err(format!(
                        "kv store \"{store}\" entry quota exceeded: max {} entries allowed",
                        lim.max_entries_per_store
                    ));
                }
                let proj = self.total_bytes.saturating_add(nb);
                if proj > lim.max_total_bytes_per_store {
                    return Err(format!(
                        "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                        lim.max_total_bytes_per_store
                    ));
                }
                self.total_bytes = proj;
                self.next_version = ver;
                self.sorted_keys.insert(v.key().clone());
                let exp_key = exp.map(|e| (e, v.key().clone()));
                v.insert(KvEntry {
                    value,
                    expires_at_ms: exp,
                    version: ver,
                });
                exp_key
            }
        };
        if let Some((expires_at_ms, k)) = expiry_key {
            self.push_expiry(expires_at_ms, ver, k);
        }
        Ok(ver)
    }
}
#[derive(Clone)]
pub struct KvStore {
    limits: KvStoreLimits,
    buckets: Arc<RwLock<HashMap<String, Arc<RwLock<KvBucket>>>>>,
}
impl Default for KvStore {
    fn default() -> Self {
        Self::new()
    }
}
impl KvStore {
    pub fn new() -> Self {
        Self::with_limits(KvStoreLimits::default())
    }
    pub fn with_limits(limits: KvStoreLimits) -> Self {
        Self {
            limits,
            buckets: Arc::new(RwLock::new(HashMap::new())),
        }
    }
    pub fn limits(&self) -> &KvStoreLimits {
        &self.limits
    }
    #[doc(hidden)]
    pub fn contains_store_bucket(&self, store: &str) -> bool {
        read(&self.buckets).contains_key(store)
    }
    fn check_key(&self, store: &str, key: &str) -> Result<(), String> {
        if store.trim().is_empty() {
            return Err("kv store name must be non-empty".into());
        }
        if key.is_empty() {
            return Err("kv key must be non-empty".into());
        }
        if key.len() > self.limits.max_key_bytes {
            return Err(format!(
                "kv key length ({} bytes) exceeds max_key_bytes ({})",
                key.len(),
                self.limits.max_key_bytes
            ));
        }
        Ok(())
    }
    fn check_val(&self, v: &[u8]) -> Result<(), String> {
        if v.len() > self.limits.max_value_bytes {
            return Err(format!(
                "kv value length ({} bytes) exceeds max_value_bytes ({})",
                v.len(),
                self.limits.max_value_bytes
            ));
        }
        Ok(())
    }
    fn get_bucket(&self, s: &str) -> Option<Arc<RwLock<KvBucket>>> {
        read(&self.buckets).get(s).cloned()
    }
    fn get_or_create(&self, s: &str) -> Result<Arc<RwLock<KvBucket>>, String> {
        if let Some(b) = self.get_bucket(s) {
            return Ok(b);
        }
        let mut o = write(&self.buckets);
        if let Some(b) = o.get(s) {
            return Ok(Arc::clone(b));
        }
        if o.len() >= self.limits.max_stores {
            return Err(format!(
                "kv store quota exceeded: max {} stores allowed",
                self.limits.max_stores
            ));
        }
        let b = Arc::new(RwLock::new(KvBucket::default()));
        o.insert(s.to_owned(), Arc::clone(&b));
        Ok(b)
    }
    fn prune(&self, s: &str, b: &Arc<RwLock<KvBucket>>) {
        let mut o = write(&self.buckets);
        if o.get(s).is_some_and(|c| Arc::ptr_eq(c, b)) && {
            let mut i = write(b);
            if i.entries.is_empty() {
                i.removed = true;
                true
            } else {
                false
            }
        } {
            o.remove(s);
        }
    }
    fn drop_prune(
        &self,
        s: &str,
        b: &Arc<RwLock<KvBucket>>,
        g: std::sync::RwLockWriteGuard<'_, KvBucket>,
    ) {
        let empty = g.entries.is_empty();
        drop(g);
        if empty {
            self.prune(s, b);
        }
    }
    pub fn get(&self, s: &str, k: &str) -> Option<Vec<u8>> {
        let (now, b) = (now_utc_ms(), self.get_bucket(s)?);
        read(&b)
            .entries
            .get(k)
            .filter(|e| !e.is_expired(now))
            .map(|e| e.value.clone())
    }
    pub fn get_with_version(&self, s: &str, k: &str) -> Option<KvVersionedValue> {
        let (now, b) = (now_utc_ms(), self.get_bucket(s)?);
        read(&b)
            .entries
            .get(k)
            .filter(|e| !e.is_expired(now))
            .map(|e| KvVersionedValue {
                value: e.value.clone(),
                version: e.version,
            })
    }
    fn set_inner(
        &self,
        s: &str,
        k: String,
        v: Vec<u8>,
        exp: Option<u64>,
        now: u64,
    ) -> Result<(), String> {
        self.check_key(s, &k)?;
        self.check_val(&v)?;
        loop {
            let b = self.get_or_create(s)?;
            let mut g = write(&b);
            if g.removed {
                drop(g);
                continue;
            }
            if let Err(e) = g.upsert(s, k, v, exp, now, &self.limits) {
                self.drop_prune(s, &b, g);
                return Err(e);
            }
            return Ok(());
        }
    }
    pub fn set(&self, s: &str, k: String, v: Vec<u8>) -> Result<(), String> {
        self.set_inner(s, k, v, None, now_utc_ms())
    }
    pub fn set_with_ttl(&self, s: &str, k: String, v: Vec<u8>, ttl: u64) -> Result<(), String> {
        self.check_key(s, &k)?;
        self.check_val(&v)?;
        if ttl == 0 {
            let _ = self.delete(s, &k);
            return Ok(());
        }
        let now = now_utc_ms();
        self.set_inner(s, k, v, Some(now.saturating_add(ttl)), now)
    }
    pub fn increment(
        &self,
        s: &str,
        k: String,
        delta: i64,
        ttl: Option<u64>,
    ) -> Result<i64, String> {
        self.check_key(s, &k)?;
        let now = now_utc_ms();
        loop {
            let b = if ttl == Some(0) {
                match self.get_bucket(s) {
                    Some(b) => b,
                    None => {
                        self.check_val(delta.to_string().as_bytes())?;
                        return Ok(delta);
                    }
                }
            } else {
                self.get_or_create(s)?
            };
            let mut g = write(&b);
            if g.removed {
                drop(g);
                continue;
            }
            let res = (|| -> Result<i64, String> {
                let (cur, ex) = match g.entries.get(&k).filter(|e| !e.is_expired(now)) {
                    Some(e) => (
                        std::str::from_utf8(&e.value)
                            .ok()
                            .and_then(|x| x.parse::<i64>().ok())
                            .ok_or_else(|| {
                                format!("kv key \"{k}\" in store \"{s}\" is not a valid integer")
                            })?,
                        e.expires_at_ms,
                    ),
                    None => (0, None),
                };
                let next = cur.checked_add(delta).ok_or_else(|| {
                    format!("kv increment overflow for key \"{k}\" in store \"{s}\"")
                })?;
                let enc = next.to_string().into_bytes();
                self.check_val(&enc)?;
                if ttl == Some(0) {
                    let _ = g.remove_key(&k);
                    return Ok(next);
                }
                g.upsert(
                    s,
                    k,
                    enc,
                    ttl.map(|t| now.saturating_add(t)).or(ex),
                    now,
                    &self.limits,
                )?;
                Ok(next)
            })();
            if res.is_err() || ttl == Some(0) {
                self.drop_prune(s, &b, g);
            }
            return res;
        }
    }
    pub fn compare_and_swap(
        &self,
        s: &str,
        k: String,
        expected: Option<u64>,
        val: Vec<u8>,
        ttl: Option<u64>,
    ) -> Result<KvCompareAndSwapResponse, String> {
        self.check_key(s, &k)?;
        self.check_val(&val)?;
        let now = now_utc_ms();
        loop {
            let b = if expected.is_some() || ttl == Some(0) {
                match self.get_bucket(s) {
                    Some(b) => b,
                    None => {
                        let sw = expected.is_none();
                        return Ok(KvCompareAndSwapResponse {
                            swapped: sw,
                            version: u64::from(sw),
                        });
                    }
                }
            } else {
                self.get_or_create(s)?
            };
            let mut g = write(&b);
            if g.removed {
                drop(g);
                continue;
            }
            let cur = g
                .entries
                .get(&k)
                .filter(|e| !e.is_expired(now))
                .map(|e| e.version);
            if cur != expected {
                self.drop_prune(s, &b, g);
                return Ok(KvCompareAndSwapResponse {
                    swapped: false,
                    version: cur.unwrap_or(0),
                });
            }
            if ttl == Some(0) {
                let version = g.alloc_ver();
                let _ = g.remove_key(&k);
                self.drop_prune(s, &b, g);
                return Ok(KvCompareAndSwapResponse {
                    swapped: true,
                    version,
                });
            }
            match g.upsert(
                s,
                k,
                val,
                ttl.map(|t| now.saturating_add(t)),
                now,
                &self.limits,
            ) {
                Ok(version) => {
                    return Ok(KvCompareAndSwapResponse {
                        swapped: true,
                        version,
                    });
                }
                Err(e) => {
                    self.drop_prune(s, &b, g);
                    return Err(e);
                }
            }
        }
    }
    pub fn delete(&self, s: &str, k: &str) -> bool {
        let Some(b) = self.get_bucket(s) else {
            return false;
        };
        let now = now_utc_ms();
        let (rm, empty) = {
            let mut g = write(&b);
            g.remove_key(k).map_or((false, false), |o| {
                (!o.is_expired(now), g.entries.is_empty())
            })
        };
        if empty {
            self.prune(s, &b);
        }
        rm
    }
    pub fn exists(&self, s: &str, k: &str) -> bool {
        let now = now_utc_ms();
        self.get_bucket(s)
            .is_some_and(|b| read(&b).entries.get(k).is_some_and(|e| !e.is_expired(now)))
    }
    pub fn list_keys(&self, s: &str, prefix: Option<&str>) -> Vec<String> {
        let Some(b) = self.get_bucket(s) else {
            return Vec::new();
        };
        let (now, g) = (now_utc_ms(), read(&b));
        let live = |k: &&String| {
            g.entries
                .get(k.as_str())
                .is_some_and(|e| !e.is_expired(now))
        };
        match prefix {
            Some(p) if !p.is_empty() => g
                .sorted_keys
                .range::<str, _>((Bound::Included(p), Bound::Unbounded))
                .take_while(|k| k.starts_with(p))
                .filter(live)
                .cloned()
                .collect(),
            _ => g.sorted_keys.iter().filter(live).cloned().collect(),
        }
    }
    pub fn list_keys_page(
        &self,
        store: &str,
        prefix: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<KvListKeysPageResponse, String> {
        self.list_keys_page_with_budget(
            store,
            prefix,
            cursor,
            limit,
            crate::limits::DEFAULT_MAX_PAYLOAD_BYTES,
        )
    }
    pub fn list_keys_page_with_budget(
        &self,
        store: &str,
        prefix: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
        max_payload_bytes: usize,
    ) -> Result<KvListKeysPageResponse, String> {
        if store.trim().is_empty() {
            return Err("kv store name must be non-empty".into());
        }
        let page_limit = match limit {
            Some(0) => return Err("kv list_keys_page limit must be at least 1".into()),
            Some(n) => n.min(MAX_KV_LIST_PAGE_LIMIT),
            None => DEFAULT_KV_LIST_PAGE_LIMIT,
        };
        let Some(b) = self.get_bucket(store) else {
            return Ok(KvListKeysPageResponse {
                keys: Vec::new(),
                list_complete: true,
                cursor: None,
            });
        };
        let (now, g) = (now_utc_ms(), read(&b));
        let non_empty_prefix = prefix.filter(|p| !p.is_empty());
        let start_bound = match (non_empty_prefix, cursor) {
            (Some(p), Some(c)) if c >= p => Bound::Excluded(c),
            (Some(p), _) => Bound::Included(p),
            (None, Some(c)) => Bound::Excluded(c),
            (None, None) => Bound::Unbounded,
        };
        let mut keys = Vec::new();
        let mut keys_encoded_bytes = 0usize;
        let mut has_more = false;
        for k in g
            .sorted_keys
            .range::<str, _>((start_bound, Bound::Unbounded))
        {
            if let Some(p) = non_empty_prefix
                && !k.starts_with(p)
            {
                break;
            }
            if !g
                .entries
                .get(k.as_str())
                .is_some_and(|e| !e.is_expired(now))
            {
                continue;
            }
            if keys.len() >= page_limit {
                has_more = true;
                break;
            }
            let entry_bytes = postcard_varint_len(k.len()).saturating_add(k.len());
            // Account for vec length varint, accumulated keys + candidate, bool, and worst-case cursor = Some(k).
            let projected_total = postcard_varint_len(keys.len().saturating_add(1))
                .saturating_add(keys_encoded_bytes)
                .saturating_add(entry_bytes)
                .saturating_add(2)
                .saturating_add(entry_bytes);
            if projected_total > max_payload_bytes {
                if keys.is_empty() {
                    return Err(format!(
                        "kv list_keys_page entry ({projected_total} bytes) exceeds max payload ({max_payload_bytes} bytes)"
                    ));
                }
                has_more = true;
                break;
            }
            keys_encoded_bytes = keys_encoded_bytes.saturating_add(entry_bytes);
            keys.push(k.clone());
        }
        let next_cursor = if has_more { keys.last().cloned() } else { None };
        Ok(KvListKeysPageResponse {
            keys,
            list_complete: !has_more,
            cursor: next_cursor,
        })
    }
    pub fn get_many(&self, store: &str, keys: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
        if store.trim().is_empty() {
            return Err("kv store name must be non-empty".into());
        }
        if keys.len() > MAX_KV_BATCH_SIZE {
            return Err(format!(
                "kv get_many batch size ({}) exceeds maximum ({MAX_KV_BATCH_SIZE})",
                keys.len()
            ));
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let Some(b) = self.get_bucket(store) else {
            return Ok(vec![None; keys.len()]);
        };
        let (now, g) = (now_utc_ms(), read(&b));
        Ok(keys
            .iter()
            .map(|k| {
                g.entries
                    .get(k.as_str())
                    .filter(|e| !e.is_expired(now))
                    .map(|e| e.value.clone())
            })
            .collect())
    }
    pub fn set_many(&self, store: &str, entries: Vec<KvSetManyEntry>) -> Result<(), String> {
        if store.trim().is_empty() {
            return Err("kv store name must be non-empty".into());
        }
        if entries.len() > MAX_KV_BATCH_SIZE {
            return Err(format!(
                "kv set_many batch size ({}) exceeds maximum ({MAX_KV_BATCH_SIZE})",
                entries.len()
            ));
        }
        for entry in &entries {
            self.check_key(store, &entry.key)?;
            self.check_val(&entry.value)?;
        }
        if entries.is_empty() {
            return Ok(());
        }
        let has_writes = entries.iter().any(|e| e.ttl_ms != Some(0));
        let now = now_utc_ms();
        let mut last_idx: HashMap<&str, usize> = HashMap::with_capacity(entries.len());
        for (idx, entry) in entries.iter().enumerate() {
            last_idx.insert(entry.key.as_str(), idx);
        }
        let final_indices: Vec<usize> = (0..entries.len())
            .filter(|&idx| last_idx.get(entries[idx].key.as_str()) == Some(&idx))
            .collect();
        drop(last_idx);
        loop {
            let b = if has_writes {
                self.get_or_create(store)?
            } else {
                let Some(b) = self.get_bucket(store) else {
                    return Ok(());
                };
                b
            };
            let mut g = write(&b);
            if g.removed {
                drop(g);
                continue;
            }
            let project = |bucket: &KvBucket| -> (usize, usize) {
                let mut pe = bucket.entries.len();
                let mut pb = bucket.total_bytes;
                for &idx in &final_indices {
                    let entry = &entries[idx];
                    if let Some(old) = bucket.entries.get(&entry.key) {
                        pe = pe.saturating_sub(1);
                        pb = pb.saturating_sub(entry.key.len() + old.value.len());
                    }
                    if entry.ttl_ms != Some(0) {
                        pe = pe.saturating_add(1);
                        pb = pb.saturating_add(entry.key.len().saturating_add(entry.value.len()));
                    }
                }
                (pe, pb)
            };
            let (mut proj_entries, mut proj_bytes) = project(&g);
            if proj_entries > self.limits.max_entries_per_store
                || proj_bytes > self.limits.max_total_bytes_per_store
            {
                g.evict(now);
                (proj_entries, proj_bytes) = project(&g);
            }
            if proj_entries > self.limits.max_entries_per_store {
                self.drop_prune(store, &b, g);
                return Err(format!(
                    "kv store \"{store}\" entry quota exceeded: max {} entries allowed",
                    self.limits.max_entries_per_store
                ));
            }
            if proj_bytes > self.limits.max_total_bytes_per_store {
                self.drop_prune(store, &b, g);
                return Err(format!(
                    "kv store \"{store}\" byte quota exceeded: max {} bytes allowed",
                    self.limits.max_total_bytes_per_store
                ));
            }
            let mut ops: Vec<Option<KvSetManyEntry>> = entries.into_iter().map(Some).collect();
            {
                let bucket = &mut *g;
                for idx in final_indices {
                    let Some(entry) = ops[idx].take() else {
                        continue;
                    };
                    if entry.ttl_ms == Some(0) {
                        let _ = bucket.remove_key(&entry.key);
                        continue;
                    }
                    let exp = entry.ttl_ms.map(|t| now.saturating_add(t));
                    let ver = bucket.alloc_ver();
                    let nb = entry.key.len().saturating_add(entry.value.len());
                    let expiry_key = match bucket.entries.entry(entry.key) {
                        Entry::Occupied(mut o) => {
                            bucket.total_bytes = bucket
                                .total_bytes
                                .saturating_sub(o.key().len() + o.get().value.len())
                                .saturating_add(nb);
                            *o.get_mut() = KvEntry {
                                value: entry.value,
                                expires_at_ms: exp,
                                version: ver,
                            };
                            exp.map(|e| (e, o.key().clone()))
                        }
                        Entry::Vacant(v) => {
                            bucket.total_bytes = bucket.total_bytes.saturating_add(nb);
                            bucket.sorted_keys.insert(v.key().clone());
                            let ek = exp.map(|e| (e, v.key().clone()));
                            v.insert(KvEntry {
                                value: entry.value,
                                expires_at_ms: exp,
                                version: ver,
                            });
                            ek
                        }
                    };
                    if let Some((expires_at_ms, k)) = expiry_key {
                        bucket.push_expiry(expires_at_ms, ver, k);
                    }
                }
            }
            if g.entries.is_empty() {
                self.drop_prune(store, &b, g);
            }
            return Ok(());
        }
    }
    pub fn delete_many(&self, store: &str, keys: &[String]) -> Result<Vec<bool>, String> {
        if store.trim().is_empty() {
            return Err("kv store name must be non-empty".into());
        }
        if keys.len() > MAX_KV_BATCH_SIZE {
            return Err(format!(
                "kv delete_many batch size ({}) exceeds maximum ({MAX_KV_BATCH_SIZE})",
                keys.len()
            ));
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let Some(b) = self.get_bucket(store) else {
            return Ok(vec![false; keys.len()]);
        };
        let now = now_utc_ms();
        let (deleted, empty) = {
            let mut g = write(&b);
            let deleted = keys
                .iter()
                .map(|k| g.remove_key(k).is_some_and(|o| !o.is_expired(now)))
                .collect();
            (deleted, g.entries.is_empty())
        };
        if empty {
            self.prune(store, &b);
        }
        Ok(deleted)
    }
    pub async fn save_snapshot(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        sk: &MlDsa65SecretKey,
    ) -> Result<(), String> {
        let now = now_utc_ms();
        let pairs: Vec<_> = read(&self.buckets)
            .iter()
            .map(|(n, b)| (n.clone(), Arc::clone(b)))
            .collect();
        let mut snap: BTreeMap<String, BTreeMap<String, KvSnapshotEntry>> = BTreeMap::new();
        for (n, b) in pairs {
            let entries: BTreeMap<_, _> = read(&b)
                .entries
                .iter()
                .filter(|(_, e)| !e.is_expired(now))
                .map(|(k, e)| {
                    (
                        k.clone(),
                        KvSnapshotEntry {
                            value: e.value.clone(),
                            expires_at_ms: e.expires_at_ms,
                        },
                    )
                })
                .collect();
            if !entries.is_empty() {
                snap.insert(n, entries);
            }
        }
        let enc = encode_postcard(&snap).map_err(|e| e.to_string())?;
        let mut payload = Vec::with_capacity(KV_SNAPSHOT_V2_MAGIC.len() + enc.len());
        payload.extend_from_slice(KV_SNAPSHOT_V2_MAGIC);
        payload.extend_from_slice(&enc);
        let bytes = KvSnapshotEnvelope::sign(sk, url.as_str(), payload)?.to_postcard()?;
        fs.file(url.clone())
            .map_err(|e| format!("failed to open kv snapshot at {url}: {e}"))?
            .write(
                cordis_fs::WriteSource::Bytes(bytes),
                cordis_fs::WriteOptions::default(),
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("failed to persist kv snapshot to {url}: {e}"))
    }
    pub async fn load_snapshot<'a>(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        v: impl Into<KvSnapshotVerifier<'a>>,
    ) -> Result<(), String> {
        self.load_snapshot_with_policy(fs, url, Some(v.into()), KvSnapshotPolicy::Strict)
            .await
    }
    pub async fn load_snapshot_with_policy<'a>(
        &self,
        fs: &cordis_fs::Fs,
        url: &Url,
        verifier: Option<KvSnapshotVerifier<'a>>,
        policy: KvSnapshotPolicy,
    ) -> Result<(), String> {
        let mut stream = fs
            .file(url.clone())
            .map_err(|e| format!("failed to open kv snapshot at {url}: {e}"))?
            .stream(None)
            .map_err(|e| format!("failed to stream kv snapshot from {url}: {e}"))?;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let c = chunk.map_err(|e| format!("failed to read kv snapshot from {url}: {e}"))?;
            if bytes
                .len()
                .checked_add(c.len())
                .is_none_or(|n| n > self.limits.max_snapshot_bytes)
            {
                return Err(format!(
                    "kv snapshot at {url} exceeds max_snapshot_bytes ({})",
                    self.limits.max_snapshot_bytes
                ));
            }
            bytes.extend_from_slice(&c);
        }
        let loaded = match policy {
            KvSnapshotPolicy::Strict => {
                let v = verifier.ok_or_else(|| {
                    "strict kv snapshot policy requires a trusted ML-DSA-65 verifier".to_owned()
                })?;
                let env = KvSnapshotEnvelope::from_postcard(&bytes)?;
                env.verify(v, url.as_str())?;
                decode_bounded_snapshot(&env.payload, &self.limits)?
            }
            KvSnapshotPolicy::AllowUnsignedLegacy => match verifier {
                Some(v) => match KvSnapshotEnvelope::from_postcard(&bytes) {
                    Ok(env) => {
                        env.verify(v, url.as_str())?;
                        decode_bounded_snapshot(&env.payload, &self.limits)?
                    }
                    Err(_) => decode_bounded_snapshot(&bytes, &self.limits)?,
                },
                None => decode_bounded_snapshot(&bytes, &self.limits)?,
            },
        };
        let mut outer = write(&self.buckets);
        for old in outer.values() {
            write(old).removed = true;
        }
        *outer = loaded;
        Ok(())
    }
}
pub fn kv_rpc_service(store: KvStore) -> WasmRpcService {
    let s = store.clone();
    WasmRpcService::new_sync_with_context(SERVICE_KV, move |c, m, p| match m {
        "get" => rpc_sync(&p, |r: KvGetRequest| {
            c.check_kv_store(&r.store)?;
            Ok(KvGetResponse {
                value: s.get(&r.store, &r.key),
            })
        }),
        "set" => rpc_sync(&p, |r: KvSetRequest| {
            c.check_kv_store(&r.store)?;
            s.set(&r.store, r.key, r.value)
        }),
        "set_with_ttl" => rpc_sync(&p, |r: KvSetWithTtlRequest| {
            c.check_kv_store(&r.store)?;
            s.set_with_ttl(&r.store, r.key, r.value, r.ttl_ms)
        }),
        "delete" => rpc_sync(&p, |r: KvDeleteRequest| {
            c.check_kv_store(&r.store)?;
            Ok(KvDeleteResponse {
                deleted: s.delete(&r.store, &r.key),
            })
        }),
        "exists" => rpc_sync(&p, |r: KvExistsRequest| {
            c.check_kv_store(&r.store)?;
            Ok(KvExistsResponse {
                exists: s.exists(&r.store, &r.key),
            })
        }),
        "list_keys" => rpc_sync(&p, |r: KvListKeysRequest| {
            c.check_kv_store(&r.store)?;
            Ok(KvListKeysResponse {
                keys: s.list_keys(&r.store, None),
            })
        }),
        "list_keys_prefix" => rpc_sync(&p, |r: KvListKeysPrefixRequest| {
            c.check_kv_store(&r.store)?;
            Ok(KvListKeysResponse {
                keys: s.list_keys(&r.store, Some(&r.prefix)),
            })
        }),
        "list_keys_page" => rpc_sync_bounded(
            &p,
            crate::limits::DEFAULT_MAX_PAYLOAD_BYTES,
            |r: KvListKeysPageRequest| {
                c.check_kv_store(&r.store)?;
                s.list_keys_page(
                    &r.store,
                    r.prefix.as_deref(),
                    r.cursor.as_deref(),
                    r.limit.map(|l| l as usize),
                )
            },
        ),
        "get_many" => rpc_sync_bounded(
            &p,
            crate::limits::DEFAULT_MAX_PAYLOAD_BYTES,
            |r: KvGetManyRequest| {
                c.check_kv_store(&r.store)?;
                Ok(KvGetManyResponse {
                    values: s.get_many(&r.store, &r.keys)?,
                })
            },
        ),
        "set_many" => rpc_sync_bounded(
            &p,
            crate::limits::DEFAULT_MAX_PAYLOAD_BYTES,
            |r: KvSetManyRequest| {
                c.check_kv_store(&r.store)?;
                s.set_many(&r.store, r.entries)
            },
        ),
        "delete_many" => rpc_sync_bounded(
            &p,
            crate::limits::DEFAULT_MAX_PAYLOAD_BYTES,
            |r: KvDeleteManyRequest| {
                c.check_kv_store(&r.store)?;
                Ok(KvDeleteManyResponse {
                    deleted: s.delete_many(&r.store, &r.keys)?,
                })
            },
        ),
        "increment" => rpc_sync(&p, |r: KvIncrementRequest| {
            c.check_kv_store(&r.store)?;
            Ok(KvIncrementResponse {
                value: s.increment(&r.store, r.key, r.delta, r.ttl_ms)?,
            })
        }),
        "get_with_version" => rpc_sync(&p, |r: KvGetWithVersionRequest| {
            c.check_kv_store(&r.store)?;
            Ok(KvGetWithVersionResponse {
                entry: s.get_with_version(&r.store, &r.key),
            })
        }),
        "compare_and_swap" => rpc_sync(&p, |r: KvCompareAndSwapRequest| {
            c.check_kv_store(&r.store)?;
            s.compare_and_swap(&r.store, r.key, r.expected_version, r.value, r.ttl_ms)
        }),
        _ => Err(unknown_method(SERVICE_KV, m)),
    })
    .with_typed_kv(store)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KvSnapshotPolicy {
    #[default]
    Strict,
    AllowUnsignedLegacy,
}
#[derive(Debug, Clone, Copy)]
pub enum KvSnapshotVerifier<'a> {
    PublicKey(&'a MlDsa65PublicKey),
    TrustStore(&'a WasmTrustStore),
}
impl<'a> KvSnapshotVerifier<'a> {
    fn resolve(self, id: &Blake3Hash) -> Result<&'a MlDsa65PublicKey, String> {
        match self {
            Self::PublicKey(pk) if pk.key_id() == *id => Ok(pk),
            Self::TrustStore(s) => s
                .get(id)
                .ok_or_else(|| format!("untrusted kv snapshot signing key {id}")),
            Self::PublicKey(_) => Err(format!("untrusted kv snapshot signing key {id}")),
        }
    }
}
impl<'a> From<&'a MlDsa65PublicKey> for KvSnapshotVerifier<'a> {
    fn from(pk: &'a MlDsa65PublicKey) -> Self {
        Self::PublicKey(pk)
    }
}
impl<'a> From<&'a WasmTrustStore> for KvSnapshotVerifier<'a> {
    fn from(s: &'a WasmTrustStore) -> Self {
        Self::TrustStore(s)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvSnapshotEnvelope {
    pub version: u16,
    pub key_id: Blake3Hash,
    pub scope: String,
    pub digest: Blake3Hash,
    pub payload: Vec<u8>,
    pub signature: MlDsa65Signature,
}
impl KvSnapshotEnvelope {
    pub fn compute_digest(
        version: u16,
        key_id: &Blake3Hash,
        scope: &str,
        payload: &[u8],
    ) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        h.update(KV_SNAPSHOT_DIGEST_DOMAIN)
            .update(&version.to_le_bytes())
            .update(key_id.as_bytes())
            .update_len_prefixed(scope.as_bytes())
            .update_len_prefixed(payload);
        h.finalize()
    }
    fn sign_inner(
        sk: &MlDsa65SecretKey,
        scope: impl Into<String>,
        payload: Vec<u8>,
        det: bool,
    ) -> Result<Self, String> {
        let (scope, key_id) = (scope.into(), sk.public_key().key_id());
        let digest = Self::compute_digest(KV_SNAPSHOT_ENVELOPE_VERSION, &key_id, &scope, &payload);
        let signature = sign_ml_dsa_65_digest(sk, &digest, KV_SNAPSHOT_SIGNATURE_CONTEXT, det)
            .map_err(|e| format!("failed to sign kv snapshot envelope: {e}"))?;
        Ok(Self {
            version: KV_SNAPSHOT_ENVELOPE_VERSION,
            key_id,
            scope,
            digest,
            payload,
            signature,
        })
    }
    pub fn sign(
        sk: &MlDsa65SecretKey,
        scope: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<Self, String> {
        Self::sign_inner(sk, scope, payload, false)
    }
    pub fn sign_deterministic(
        sk: &MlDsa65SecretKey,
        scope: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<Self, String> {
        Self::sign_inner(sk, scope, payload, true)
    }
    pub fn to_postcard(&self) -> Result<Vec<u8>, String> {
        cordis_core::codec::encode_postcard(self)
            .map_err(|e| format!("failed to encode kv snapshot envelope: {e}"))
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, String> {
        decode_versioned_postcard_envelope(
            bytes,
            KV_SNAPSHOT_ENVELOPE_VERSION,
            |e: &Self| e.version,
            "kv snapshot envelope",
        )
    }
    pub fn verify<'a>(
        &self,
        v: impl Into<KvSnapshotVerifier<'a>>,
        expected_scope: &str,
    ) -> Result<Blake3Hash, String> {
        if self.version != KV_SNAPSHOT_ENVELOPE_VERSION {
            return Err(format!(
                "unsupported kv snapshot envelope version {} (expected {})",
                self.version, KV_SNAPSHOT_ENVELOPE_VERSION
            ));
        }
        if self.scope != expected_scope {
            return Err(format!(
                "kv snapshot scope mismatch: expected {expected_scope:?}, got {:?}",
                self.scope
            ));
        }
        let actual =
            Self::compute_digest(self.version, &self.key_id, expected_scope, &self.payload);
        if actual != self.digest {
            return Err(format!(
                "kv snapshot BLAKE3 digest mismatch: expected {}, got {actual}",
                self.digest
            ));
        }
        v.into()
            .resolve(&self.key_id)?
            .verify_strict(
                actual.as_bytes(),
                &self.signature,
                KV_SNAPSHOT_SIGNATURE_CONTEXT,
            )
            .map_err(|e| {
                format!(
                    "kv snapshot ML-DSA-65 signature verification failed for key {}: {e}",
                    self.key_id
                )
            })?;
        Ok(self.key_id)
    }
}
#[derive(Serialize, Deserialize)]
struct KvSnapshotEntry {
    value: Vec<u8>,
    expires_at_ms: Option<u64>,
}
fn peek_varint(bytes: &[u8]) -> Option<usize> {
    let (mut val, mut shift) = (0usize, 0u32);
    for &b in bytes.iter().take(10) {
        val |= ((b & 0x7f) as usize).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}
#[doc(hidden)]
pub fn decode_bounded_snapshot(
    bytes: &[u8],
    lim: &KvStoreLimits,
) -> Result<HashMap<String, Arc<RwLock<KvBucket>>>, String> {
    if bytes.len() > lim.max_snapshot_bytes {
        return Err(format!(
            "kv snapshot exceeds max_snapshot_bytes ({})",
            lim.max_snapshot_bytes
        ));
    }
    let now = now_utc_ms();
    let (is_v2, payload) = match bytes.strip_prefix(KV_SNAPSHOT_V2_MAGIC) {
        Some(rest) => (true, rest),
        None => (false, bytes),
    };
    if peek_varint(payload).is_some_and(|n| n > lim.max_stores) {
        return Err(format!(
            "kv snapshot exceeds max_stores ({})",
            lim.max_stores
        ));
    }
    let raw: BTreeMap<String, BTreeMap<String, KvSnapshotEntry>> = if is_v2 {
        cordis_core::codec::decode_postcard(payload).map_err(|e| e.to_string())?
    } else {
        let m: BTreeMap<String, BTreeMap<String, Vec<u8>>> =
            cordis_core::codec::decode_postcard(payload).map_err(|e| e.to_string())?;
        m.into_iter()
            .map(|(s, es)| {
                (
                    s,
                    es.into_iter()
                        .map(|(k, value)| {
                            (
                                k,
                                KvSnapshotEntry {
                                    value,
                                    expires_at_ms: None,
                                },
                            )
                        })
                        .collect(),
                )
            })
            .collect()
    };
    if raw.len() > lim.max_stores {
        return Err(format!(
            "kv snapshot exceeds max_stores ({})",
            lim.max_stores
        ));
    }
    let mut loaded = HashMap::with_capacity(raw.len());
    for (store, entries) in raw {
        if store.trim().is_empty() {
            return Err("kv snapshot store name must be non-empty".into());
        }
        let mut bucket = KvBucket::default();
        for (key, e) in entries {
            if key.is_empty() {
                return Err("kv snapshot key must be non-empty".into());
            }
            if key.len() > lim.max_key_bytes {
                return Err(format!(
                    "kv snapshot key length ({} bytes) exceeds max_key_bytes ({})",
                    key.len(),
                    lim.max_key_bytes
                ));
            }
            if e.value.len() > lim.max_value_bytes {
                return Err(format!(
                    "kv snapshot value length ({} bytes) exceeds max_value_bytes ({})",
                    e.value.len(),
                    lim.max_value_bytes
                ));
            }
            if e.expires_at_ms.is_some_and(|x| now >= x) {
                continue;
            }
            if bucket.entries.len() >= lim.max_entries_per_store {
                return Err(format!(
                    "kv snapshot store \"{store}\" exceeds max_entries_per_store ({})",
                    lim.max_entries_per_store
                ));
            }
            if bucket.total_bytes.saturating_add(key.len() + e.value.len())
                > lim.max_total_bytes_per_store
            {
                return Err(format!(
                    "kv snapshot store \"{store}\" exceeds max_total_bytes_per_store ({})",
                    lim.max_total_bytes_per_store
                ));
            }
            bucket.upsert(&store, key, e.value, e.expires_at_ms, now, lim)?;
        }
        if !bucket.entries.is_empty() {
            loaded.insert(store, Arc::new(RwLock::new(bucket)));
        }
    }
    Ok(loaded)
}

// --- SSR & Template Bridge ---
#[cfg(feature = "ssr-bridge")]
mod ssr {
    use super::*;
    use crate::error::{WasmErrorContext, WasmLifecycleStage};
    use crate::limits::DEFAULT_MAX_GLOBAL_HEAD_HOOKS;
    use crate::loader::WasmPluginHandleSlot;
    pub const DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK: usize = 64;
    pub const DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS: usize = 256;
    pub const DEFAULT_MAX_HEAD_BYTES_PER_HOOK: usize = 16 * 1024;
    pub const DEFAULT_MAX_TOTAL_HEAD_BYTES: usize = 64 * 1024;
    pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;
    pub const DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN: usize = 64;
    pub const DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS: usize = 1024;
    const MAX_CONCURRENT: usize = 16;
    #[cfg(feature = "template-bridge")]
    pub const MAX_TEMPLATE_CONFIG_DEPTH: usize = crate::host::MAX_CONFIG_TREE_DEPTH;
    #[cfg(feature = "template-bridge")]
    pub const DEFAULT_MAX_TEMPLATE_CONFIG_NODES: usize = crate::host::MAX_CONFIG_TREE_NODES;
    #[cfg(feature = "template-bridge")]
    pub const DEFAULT_MAX_TEMPLATE_CONFIG_BYTES: usize = crate::limits::DEFAULT_MAX_PAYLOAD_BYTES;
    pub type SsrFragmentRenderer = Arc<
        dyn Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    >;
    pub type SsrTemplateRenderer = Arc<
        dyn Fn(RenderTemplateRequest) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
            + Send
            + Sync
            + 'static,
    >;
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RegisteredHeadHook {
        pub hook_id: u64,
        pub owner_id: Option<u64>,
        pub event_name: String,
        pub priority: i32,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RegisteredSlotProvider {
        pub slot_id: u64,
        pub owner_id: Option<u64>,
        pub slot_name: String,
        pub source: SlotProviderSource,
        pub priority: i32,
    }
    #[derive(Clone)]
    #[doc(hidden)]
    pub enum SlotSnapshotSource {
        StaticEscaped(Arc<str>),
        DynamicEvent {
            event_name: Arc<str>,
            handle_slot: Option<WasmPluginHandleSlot>,
        },
    }
    #[derive(Clone)]
    #[doc(hidden)]
    pub struct SlotSnapshotEntry {
        provider: RegisteredSlotProvider,
        #[doc(hidden)]
        pub source: SlotSnapshotSource,
    }
    type SortedHooks = Arc<[(RegisteredHeadHook, Option<WasmPluginHandleSlot>)]>;
    type SortedSlot = Arc<[SlotSnapshotEntry]>;
    struct HooksInner {
        by_id: HashMap<u64, RegisteredHeadHook>,
        handles: HashMap<u64, WasmPluginHandleSlot>,
        by_owner: HashMap<u64, HashSet<u64>>,
        hooked_owners: HashSet<u64>,
        snap: SortedHooks,
    }
    impl Default for HooksInner {
        fn default() -> Self {
            Self {
                by_id: HashMap::new(),
                handles: HashMap::new(),
                by_owner: HashMap::new(),
                hooked_owners: HashSet::new(),
                snap: Arc::from([]),
            }
        }
    }
    impl HooksInner {
        fn rebuild(&mut self) {
            let mut v: Vec<_> = self
                .by_id
                .values()
                .map(|h| (h.clone(), self.handles.get(&h.hook_id).cloned()))
                .collect();
            v.sort_by_key(|(h, _)| (h.priority, h.hook_id));
            self.snap = Arc::from(v);
        }
    }
    #[derive(Default)]
    struct SlotsInner {
        by_id: HashMap<u64, RegisteredSlotProvider>,
        handles: HashMap<u64, WasmPluginHandleSlot>,
        escaped: HashMap<u64, Arc<str>>,
        by_slot: HashMap<String, HashSet<u64>>,
        by_owner: HashMap<u64, HashSet<u64>>,
        snaps: HashMap<String, SortedSlot>,
    }
    impl SlotsInner {
        fn rebuild(&mut self, slot: &str) {
            let Some(ids) = self.by_slot.get(slot).filter(|s| !s.is_empty()) else {
                self.snaps.remove(slot);
                return;
            };
            let mut v: Vec<_> = ids
                .iter()
                .filter_map(|id| {
                    let p = self.by_id.get(id)?.clone();
                    let source = match &p.source {
                        SlotProviderSource::Text(_) => {
                            SlotSnapshotSource::StaticEscaped(self.escaped.get(id).cloned()?)
                        }
                        SlotProviderSource::Event(ev) => SlotSnapshotSource::DynamicEvent {
                            event_name: Arc::from(ev.as_str()),
                            handle_slot: self.handles.get(id).cloned(),
                        },
                    };
                    Some(SlotSnapshotEntry {
                        provider: p,
                        source,
                    })
                })
                .collect();
            v.sort_by_key(|e| (e.provider.priority, e.provider.slot_id));
            self.snaps.insert(slot.to_owned(), Arc::from(v));
        }
    }
    fn head_bytes(el: &cordis_ssr::HeadElement) -> usize {
        match el {
            cordis_ssr::HeadElement::Meta { name, content } => {
                name.len().saturating_add(content.len())
            }
            cordis_ssr::HeadElement::Link { rel, href } => rel.len().saturating_add(href.len()),
            cordis_ssr::HeadElement::Style(c) => c.len(),
        }
    }
    pub fn sanitize_guest_output(raw: &str, max: usize) -> Result<String, String> {
        if raw.len() > max {
            return Err(format!(
                "guest output exceeds MAX_OUTPUT limit ({} > {max} bytes)",
                raw.len()
            ));
        }
        let esc = cordis_ssr::escape_text(raw);
        if esc.len() > max {
            return Err(format!(
                "escaped guest output exceeds MAX_OUTPUT limit ({} > {max} bytes)",
                esc.len()
            ));
        }
        Ok(esc.into_owned())
    }
    #[derive(Clone)]
    pub struct SsrBridge {
        next_id: Arc<AtomicU64>,
        max_hooks_per_plugin: Option<usize>,
        max_global_hooks: usize,
        max_head_elems_per_hook: usize,
        max_global_head_elems: usize,
        max_head_bytes_per_hook: usize,
        max_total_head_bytes: usize,
        max_slots_per_plugin: usize,
        max_global_slots: usize,
        max_output_bytes: usize,
        renderers: Arc<RwLock<HashMap<String, SsrFragmentRenderer>>>,
        default_renderer: Arc<RwLock<Option<SsrFragmentRenderer>>>,
        template_renderer: Arc<RwLock<Option<SsrTemplateRenderer>>>,
        #[cfg(feature = "template-bridge")]
        template_service: Arc<RwLock<Option<Arc<cordis_template::TemplateService>>>>,
        hooks: Arc<RwLock<HooksInner>>,
        slots: Arc<RwLock<SlotsInner>>,
    }
    impl Default for SsrBridge {
        fn default() -> Self {
            Self::new()
        }
    }
    impl SsrBridge {
        pub fn new() -> Self {
            Self {
                next_id: Arc::new(AtomicU64::new(1)),
                max_hooks_per_plugin: None,
                max_global_hooks: DEFAULT_MAX_GLOBAL_HEAD_HOOKS,
                max_head_elems_per_hook: DEFAULT_MAX_HEAD_ELEMENTS_PER_HOOK,
                max_global_head_elems: DEFAULT_MAX_GLOBAL_HEAD_ELEMENTS,
                max_head_bytes_per_hook: DEFAULT_MAX_HEAD_BYTES_PER_HOOK,
                max_total_head_bytes: DEFAULT_MAX_TOTAL_HEAD_BYTES,
                max_slots_per_plugin: DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN,
                max_global_slots: DEFAULT_MAX_GLOBAL_SLOT_PROVIDERS,
                max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
                renderers: Arc::new(RwLock::new(HashMap::new())),
                default_renderer: Arc::new(RwLock::new(None)),
                template_renderer: Arc::new(RwLock::new(None)),
                #[cfg(feature = "template-bridge")]
                template_service: Arc::new(RwLock::new(None)),
                hooks: Arc::new(RwLock::new(HooksInner::default())),
                slots: Arc::new(RwLock::new(SlotsInner::default())),
            }
        }
        pub fn with_limits(per: usize, glob: usize) -> Self {
            let mut s = Self::new();
            s.max_hooks_per_plugin = Some(per);
            s.max_global_hooks = glob;
            s
        }
        pub fn with_head_element_limits(mut self, p: usize, g: usize) -> Self {
            self.max_head_elems_per_hook = p;
            self.max_global_head_elems = g;
            self
        }
        pub fn with_head_byte_limits(mut self, p: usize, t: usize) -> Self {
            self.max_head_bytes_per_hook = p;
            self.max_total_head_bytes = t;
            self
        }
        pub fn with_head_output_limits(
            mut self,
            ep: usize,
            eg: usize,
            bp: usize,
            bt: usize,
        ) -> Self {
            self.max_head_elems_per_hook = ep;
            self.max_global_head_elems = eg;
            self.max_head_bytes_per_hook = bp;
            self.max_total_head_bytes = bt;
            self
        }
        pub fn with_slot_limits(mut self, p: usize, g: usize) -> Self {
            self.max_slots_per_plugin = p;
            self.max_global_slots = g;
            self
        }
        pub fn with_max_output_bytes(mut self, m: usize) -> Self {
            self.max_output_bytes = m;
            self
        }
        pub fn max_head_elements_per_hook(&self) -> usize {
            self.max_head_elems_per_hook
        }
        pub fn max_global_head_elements(&self) -> usize {
            self.max_global_head_elems
        }
        pub fn max_head_bytes_per_hook(&self) -> usize {
            self.max_head_bytes_per_hook
        }
        pub fn max_total_head_bytes(&self) -> usize {
            self.max_total_head_bytes
        }
        pub fn max_output_bytes(&self) -> usize {
            self.max_output_bytes
        }
        pub fn register_fragment<
            F: Fn(
                    RenderFragmentRequest,
                ) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
                + Send
                + Sync
                + 'static,
        >(
            &self,
            name: impl Into<String>,
            r: F,
        ) {
            write(&self.renderers).insert(name.into(), Arc::new(r));
        }
        pub fn with_fragment<
            F: Fn(
                    RenderFragmentRequest,
                ) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
                + Send
                + Sync
                + 'static,
        >(
            self,
            name: impl Into<String>,
            r: F,
        ) -> Self {
            self.register_fragment(name, r);
            self
        }
        pub fn set_default_renderer<
            F: Fn(
                    RenderFragmentRequest,
                ) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
                + Send
                + Sync
                + 'static,
        >(
            &self,
            r: F,
        ) {
            *write(&self.default_renderer) = Some(Arc::new(r));
        }
        pub fn set_template_renderer<
            F: Fn(
                    RenderTemplateRequest,
                ) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
                + Send
                + Sync
                + 'static,
        >(
            &self,
            r: F,
        ) {
            #[cfg(feature = "template-bridge")]
            {
                *write(&self.template_service) = None;
            }
            *write(&self.template_renderer) = Some(Arc::new(r));
        }
        pub fn clear_template_renderer(&self) {
            #[cfg(feature = "template-bridge")]
            {
                *write(&self.template_service) = None;
            }
            *write(&self.template_renderer) = None;
        }
        pub fn with_template_renderer<
            F: Fn(
                    RenderTemplateRequest,
                ) -> BoxFuture<'static, Result<RenderTemplateResponse, String>>
                + Send
                + Sync
                + 'static,
        >(
            self,
            r: F,
        ) -> Self {
            self.set_template_renderer(r);
            self
        }
        #[cfg(feature = "template-bridge")]
        pub fn set_template_service(&self, svc: Arc<cordis_template::TemplateService>) {
            *write(&self.template_service) = Some(Arc::clone(&svc));
            *write(&self.template_renderer) = Some(Arc::new(move |req: RenderTemplateRequest| {
                let svc = Arc::clone(&svc);
                Box::pin(async move {
                    let props = if req.props.is_empty() {
                        HashMap::new()
                    } else {
                        cordis_template::TemplateValue::from_postcard_map(&req.props)
                            .map_err(|e| e.to_string())?
                    };
                    Ok(RenderTemplateResponse {
                        html: svc
                            .render(&req.template_id, &props)
                            .map_err(|e| e.to_string())?
                            .html,
                    })
                })
            }));
        }
        #[cfg(feature = "template-bridge")]
        pub fn with_template_service(self, s: Arc<cordis_template::TemplateService>) -> Self {
            self.set_template_service(s);
            self
        }
        pub fn to_ssr_head_element(el: &SsrHeadElement) -> cordis_ssr::HeadElement {
            match el {
                SsrHeadElement::Meta { name, content } => cordis_ssr::HeadElement::Meta {
                    name: name.clone(),
                    content: content.clone(),
                },
                SsrHeadElement::Link { rel, href } => cordis_ssr::HeadElement::Link {
                    rel: rel.clone(),
                    href: cordis_ssr::sanitize_url_attr(href).into_owned(),
                },
                SsrHeadElement::Style(c) => cordis_ssr::HeadElement::Style(c.clone()),
            }
        }
        pub fn to_ssr_fragment_body(body: &SsrFragmentBody) -> cordis_ssr::FragmentBody {
            match body {
                SsrFragmentBody::Text(t) => cordis_ssr::FragmentBody::Text(t.clone()),
                SsrFragmentBody::Markup(m) => {
                    cordis_ssr::FragmentBody::Markup(cordis_ssr::sanitize_html_fragment(m))
                }
                SsrFragmentBody::Error(e) => cordis_ssr::FragmentBody::Error(e.clone()),
            }
        }
        pub fn sanitize_fragment_markup(&self, m: &str) -> Result<String, String> {
            if m.len() > self.max_output_bytes {
                return Err(format!(
                    "rendered fragment markup exceeds MAX_OUTPUT limit ({} > {} bytes)",
                    m.len(),
                    self.max_output_bytes
                ));
            }
            let s = cordis_ssr::sanitize_html_fragment(m);
            if s.len() > self.max_output_bytes {
                return Err(format!(
                    "sanitized fragment markup exceeds MAX_OUTPUT limit ({} > {} bytes)",
                    s.len(),
                    self.max_output_bytes
                ));
            }
            Ok(s)
        }
        pub fn to_bounded_ssr_fragment_body(
            &self,
            body: &SsrFragmentBody,
        ) -> Result<cordis_ssr::FragmentBody, String> {
            match body {
                SsrFragmentBody::Text(t) => Ok(cordis_ssr::FragmentBody::Text(t.clone())),
                SsrFragmentBody::Markup(m) => Ok(cordis_ssr::FragmentBody::Markup(
                    self.sanitize_fragment_markup(m)?,
                )),
                SsrFragmentBody::Error(e) => Ok(cordis_ssr::FragmentBody::Error(e.clone())),
            }
        }
        fn ensure_teardown(&self, c: &WasmRpcCallerContext) -> Result<(), String> {
            let (Some(oid), Some(ctx)) = (c.owner_id(), c.ctx()) else {
                return Ok(());
            };
            if !write(&self.hooks).hooked_owners.insert(oid) {
                return Ok(());
            }
            let b = self.clone();
            if let Err(e) = ctx.effect(
                move || {
                    let b = b.clone();
                    Ok(EffectOutput::sync(move || {
                        b.unregister_owner(oid);
                        Ok(())
                    }))
                },
                Some("wasm:ssr:head-hooks"),
            ) {
                write(&self.hooks).hooked_owners.remove(&oid);
                return Err(format!(
                    "failed to bind ssr head-hook cleanup to plugin fiber: {e}"
                ));
            }
            Ok(())
        }
        pub fn unregister_owner(&self, oid: u64) -> usize {
            let mut n = 0;
            {
                let mut g = write(&self.hooks);
                g.hooked_owners.remove(&oid);
                if let Some(ids) = g.by_owner.remove(&oid) {
                    let mut c = 0;
                    for id in ids {
                        g.handles.remove(&id);
                        if g.by_id.remove(&id).is_some() {
                            c += 1;
                        }
                    }
                    if c > 0 {
                        g.rebuild();
                        n += c;
                    }
                }
            }
            {
                let mut g = write(&self.slots);
                if let Some(ids) = g.by_owner.remove(&oid) {
                    let mut aff = HashSet::new();
                    for id in ids {
                        g.handles.remove(&id);
                        g.escaped.remove(&id);
                        if let Some(e) = g.by_id.remove(&id) {
                            n += 1;
                            if let Some(s) = g.by_slot.get_mut(&e.slot_name) {
                                s.remove(&id);
                                if s.is_empty() {
                                    g.by_slot.remove(&e.slot_name);
                                }
                            }
                            aff.insert(e.slot_name);
                        }
                    }
                    for s in aff {
                        g.rebuild(&s);
                    }
                }
            }
            n
        }
        pub fn hooks(&self) -> Vec<RegisteredHeadHook> {
            self.sorted_hooks_snapshot()
                .iter()
                .map(|(h, _)| h.clone())
                .collect()
        }
        pub fn hook_count(&self) -> usize {
            read(&self.hooks).by_id.len()
        }
        pub fn owner_hook_count(&self, oid: u64) -> usize {
            read(&self.hooks).by_owner.get(&oid).map_or(0, HashSet::len)
        }
        #[doc(hidden)]
        pub fn sorted_hooks_snapshot(&self) -> SortedHooks {
            Arc::clone(&read(&self.hooks).snap)
        }
        pub async fn collect_head_elements(
            &self,
            page: &cordis_ssr::PageInfo,
        ) -> Vec<cordis_ssr::HeadElement> {
            let snap = self.sorted_hooks_snapshot();
            if snap.is_empty()
                || self.max_head_elems_per_hook == 0
                || self.max_global_head_elems == 0
                || self.max_head_bytes_per_hook == 0
                || self.max_total_head_bytes == 0
            {
                return Vec::new();
            }
            let (mb, me) = (self.max_head_bytes_per_hook, self.max_head_elems_per_hook);
            let mut stream = futures_util::stream::iter((0..snap.len()).map(|i| {
                let (hook, s) = &snap[i];
                async move {
                    let handle = s.as_ref().and_then(WasmPluginHandleSlot::get)?;
                    let mut d = match handle
                        .call_ssr_head_bounded(&hook.event_name, &page.path, &page.title, mb)
                        .await
                    {
                        Ok(d) => d,
                        Err(err) => {
                            handle.report_ssr_error("head hook", &hook.event_name, &err);
                            return None;
                        }
                    };
                    d.truncate(me);
                    Some(d)
                }
            }))
            .buffered(MAX_CONCURRENT);
            let (mut raw, mut tb) = (Vec::new(), 0usize);
            while let Some(res) = stream.next().await {
                if raw.len() >= self.max_global_head_elems || tb >= self.max_total_head_bytes {
                    break;
                }
                if let Some(els) = res {
                    let (mut he, mut hb) = (0, 0usize);
                    for w in &els {
                        if raw.len() >= self.max_global_head_elems
                            || he >= me
                            || tb >= self.max_total_head_bytes
                        {
                            break;
                        }
                        let el = Self::to_ssr_head_element(w);
                        let eb = head_bytes(&el);
                        if hb.saturating_add(eb) > mb {
                            break;
                        }
                        if tb.saturating_add(eb) > self.max_total_head_bytes {
                            continue;
                        }
                        hb += eb;
                        tb += eb;
                        he += 1;
                        raw.push(el);
                    }
                }
            }
            cordis_ssr::dedupe_head_elements(raw)
        }
        #[doc(hidden)]
        pub fn register_head_hook_for_caller(
            &self,
            c: &WasmRpcCallerContext,
            ev: String,
            prio: i32,
        ) -> Result<u64, String> {
            if ev.trim().is_empty() {
                return Err("ssr head hook event_name must be non-empty".into());
            }
            self.ensure_teardown(c)?;
            let oid = c.owner_id();
            let mut g = write(&self.hooks);
            if g.by_id.len() >= self.max_global_hooks {
                return Err(format!(
                    "ssr head hook limit exceeded: global max {} head hooks reached",
                    self.max_global_hooks
                ));
            }
            if let Some(o) = oid {
                let cap = self
                    .max_hooks_per_plugin
                    .map_or(c.max_head_hooks_per_plugin(), |x| {
                        x.min(c.max_head_hooks_per_plugin())
                    });
                if g.by_owner.get(&o).map_or(0, HashSet::len) >= cap {
                    return Err(format!(
                        "ssr head hook limit exceeded: max {cap} head hooks allowed per plugin"
                    ));
                }
            }
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            g.by_id.insert(
                id,
                RegisteredHeadHook {
                    hook_id: id,
                    owner_id: oid,
                    event_name: ev,
                    priority: prio,
                },
            );
            if let Some(s) = c.plugin_handle() {
                g.handles.insert(id, s.clone());
            }
            if let Some(o) = oid {
                g.by_owner.entry(o).or_default().insert(id);
            }
            g.rebuild();
            Ok(id)
        }
        #[doc(hidden)]
        pub fn unregister_head_hook_for_caller(
            &self,
            c: &WasmRpcCallerContext,
            id: u64,
        ) -> Result<bool, String> {
            let mut g = write(&self.hooks);
            let Some(ex) = g.by_id.get(&id) else {
                return Ok(false);
            };
            if c.owner_id().is_some() && ex.owner_id != c.owner_id() {
                return Err(format!(
                    "permission denied: ssr head hook {id} is owned by another plugin"
                ));
            }
            let rm = g.by_id.remove(&id).expect("present");
            g.handles.remove(&id);
            if let Some(o) = rm.owner_id
                && let Some(s) = g.by_owner.get_mut(&o)
            {
                s.remove(&id);
                if s.is_empty() {
                    g.by_owner.remove(&o);
                }
            }
            g.rebuild();
            Ok(true)
        }
        pub fn slot_provider_count(&self) -> usize {
            read(&self.slots).by_id.len()
        }
        pub fn owner_slot_provider_count(&self, oid: u64) -> usize {
            read(&self.slots).by_owner.get(&oid).map_or(0, HashSet::len)
        }
        pub fn slot_providers(&self, slot: &str) -> Vec<RegisteredSlotProvider> {
            self.sorted_slot_snapshot(slot)
                .map(|s| s.iter().map(|e| e.provider.clone()).collect())
                .unwrap_or_default()
        }
        #[doc(hidden)]
        pub fn sorted_slot_snapshot(&self, slot: &str) -> Option<SortedSlot> {
            read(&self.slots).snaps.get(slot).cloned()
        }
        #[doc(hidden)]
        pub fn has_any_slot_snapshots(&self) -> bool {
            !read(&self.slots).snaps.is_empty()
        }
        pub async fn render_slot(&self, slot: &str, payload: &[u8]) -> Result<String, String> {
            self.render_slot_inner(slot, &[], payload).await
        }
        #[cfg(feature = "template-bridge")]
        pub fn bind_async_slot(
            &self,
            ctx: cordis_template::RenderContext,
            slot: impl Into<String>,
            payload: Vec<u8>,
        ) -> cordis_template::RenderContext {
            let (b, s, p) = (self.clone(), slot.into(), Arc::new(payload));
            let st = s.clone();
            ctx.with_async_slot(s, move || {
                let (b, st, p) = (b.clone(), st.clone(), Arc::clone(&p));
                async move {
                    b.render_slot(&st, &p)
                        .await
                        .map_err(cordis_template::TemplateError::Render)
                }
            })
        }
        pub async fn render_slot_with_props(
            &self,
            slot: &str,
            props: &[WasmConfigEntry],
        ) -> Result<String, String> {
            let leg = if props.is_empty() {
                Vec::new()
            } else {
                encode_postcard(props).map_err(|e| e.to_string())?
            };
            self.render_slot_inner(slot, props, &leg).await
        }
        async fn render_slot_inner(
            &self,
            slot: &str,
            props: &[WasmConfigEntry],
            _leg: &[u8],
        ) -> Result<String, String> {
            let Some(snap) = self.sorted_slot_snapshot(slot).filter(|s| !s.is_empty()) else {
                return Ok(String::new());
            };
            let max = self.max_output_bytes;
            if !snap
                .iter()
                .any(|e| matches!(e.source, SlotSnapshotSource::DynamicEvent { .. }))
            {
                let mut total = 0usize;
                for e in snap.iter() {
                    if let SlotSnapshotSource::StaticEscaped(s) = &e.source {
                        total = total.saturating_add(s.len());
                        if total > max {
                            return Err(format!(
                                "combined slot \"{slot}\" output exceeds MAX_OUTPUT limit ({total} > {max} bytes)"
                            ));
                        }
                    }
                }
                let mut out = String::with_capacity(total);
                for e in snap.iter() {
                    if let SlotSnapshotSource::StaticEscaped(s) = &e.source {
                        out.push_str(s);
                    }
                }
                return Ok(out);
            }
            let mut dyn_stream = futures_util::stream::iter((0..snap.len()).filter_map(|i| {
                let SlotSnapshotSource::DynamicEvent {
                    event_name,
                    handle_slot,
                } = &snap[i].source
                else {
                    return None;
                };
                let (ev, hs) = (Arc::clone(event_name), handle_slot.clone());
                Some(async move {
                    let handle = hs.as_ref().and_then(WasmPluginHandleSlot::get)?;
                    let raw = match handle.call_ssr_slot(&ev, slot, props).await {
                        Ok(raw) => raw,
                        Err(err) => {
                            handle.report_ssr_error("slot", slot, &err);
                            return None;
                        }
                    };
                    match sanitize_guest_output(&raw, max) {
                        Ok(sanitized) => Some(sanitized),
                        Err(msg) => {
                            let err = if raw.len() > max {
                                WasmHostError::PayloadTooLarge {
                                    actual_bytes: raw.len(),
                                    max_bytes: max,
                                }
                            } else {
                                WasmHostError::GuestError(msg)
                            }
                            .with_context(
                                WasmErrorContext::new(handle.name(), WasmLifecycleStage::Event)
                                    .with_event(ev.as_ref()),
                            );
                            handle.report_ssr_error("slot", slot, &err);
                            None
                        }
                    }
                })
            }))
            .buffered(MAX_CONCURRENT);
            let mut out = String::new();
            for e in snap.iter() {
                let owned: String;
                let chunk: &str = match &e.source {
                    SlotSnapshotSource::StaticEscaped(s) => s,
                    SlotSnapshotSource::DynamicEvent { .. } => {
                        let Some(Some(s)) = dyn_stream.next().await else {
                            continue;
                        };
                        owned = s;
                        &owned
                    }
                };
                if out.len().saturating_add(chunk.len()) > max {
                    return Err(format!(
                        "combined slot \"{slot}\" output exceeds MAX_OUTPUT limit ({} > {max} bytes)",
                        out.len() + chunk.len()
                    ));
                }
                out.push_str(chunk);
            }
            Ok(out)
        }
        #[doc(hidden)]
        pub fn register_slot_provider_for_caller(
            &self,
            c: &WasmRpcCallerContext,
            slot: String,
            src: SlotProviderSource,
            prio: i32,
        ) -> Result<u64, String> {
            if slot.trim().is_empty() {
                return Err("ssr slot_name must be non-empty".into());
            }
            let esc = match &src {
                SlotProviderSource::Text(t) => {
                    Some(Arc::from(sanitize_guest_output(t, self.max_output_bytes)?))
                }
                SlotProviderSource::Event(ev) => {
                    if ev.trim().is_empty() {
                        return Err("ssr slot provider event_name must be non-empty".into());
                    }
                    None
                }
            };
            self.ensure_teardown(c)?;
            let oid = c.owner_id();
            let mut g = write(&self.slots);
            if g.by_id.len() >= self.max_global_slots {
                return Err(format!(
                    "ssr slot provider limit exceeded: global max {} slot providers reached",
                    self.max_global_slots
                ));
            }
            if let Some(o) = oid
                && g.by_owner.get(&o).map_or(0, HashSet::len) >= self.max_slots_per_plugin
            {
                return Err(format!(
                    "ssr slot provider limit exceeded: max {} slot providers allowed per plugin",
                    self.max_slots_per_plugin
                ));
            }
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            g.by_slot.entry(slot.clone()).or_default().insert(id);
            g.by_id.insert(
                id,
                RegisteredSlotProvider {
                    slot_id: id,
                    owner_id: oid,
                    slot_name: slot.clone(),
                    source: src,
                    priority: prio,
                },
            );
            if let Some(e) = esc {
                g.escaped.insert(id, e);
            }
            if let Some(s) = c.plugin_handle() {
                g.handles.insert(id, s.clone());
            }
            if let Some(o) = oid {
                g.by_owner.entry(o).or_default().insert(id);
            }
            g.rebuild(&slot);
            Ok(id)
        }
        #[doc(hidden)]
        pub fn unregister_slot_provider_for_caller(
            &self,
            c: &WasmRpcCallerContext,
            id: u64,
        ) -> Result<bool, String> {
            let mut g = write(&self.slots);
            let Some(ex) = g.by_id.get(&id) else {
                return Ok(false);
            };
            if c.owner_id().is_some() && ex.owner_id != c.owner_id() {
                return Err(format!(
                    "permission denied: ssr slot provider {id} is owned by another plugin"
                ));
            }
            let rm = g.by_id.remove(&id).expect("present");
            g.handles.remove(&id);
            g.escaped.remove(&id);
            if let Some(s) = g.by_slot.get_mut(&rm.slot_name) {
                s.remove(&id);
                if s.is_empty() {
                    g.by_slot.remove(&rm.slot_name);
                }
            }
            if let Some(o) = rm.owner_id
                && let Some(s) = g.by_owner.get_mut(&o)
            {
                s.remove(&id);
                if s.is_empty() {
                    g.by_owner.remove(&o);
                }
            }
            g.rebuild(&rm.slot_name);
            Ok(true)
        }
        pub(crate) fn render_fragment_bytes(
            &self,
            req: RenderFragmentRequest,
        ) -> BoxFuture<'static, Result<RenderFragmentResponse, String>> {
            let b = self.clone();
            Box::pin(async move {
                let r = read(&b.renderers)
                    .get(&req.fragment)
                    .cloned()
                    .or_else(|| read(&b.default_renderer).clone())
                    .ok_or_else(|| format!("unknown SSR fragment \"{}\"", req.fragment))?;
                let mut resp = r(req).await?;
                if let SsrFragmentBody::Markup(ref mut m) = resp.body {
                    *m = b.sanitize_fragment_markup(m)?;
                }
                Ok(resp)
            })
        }
        #[cfg(feature = "template-bridge")]
        fn encode_props(
            props: &HashMap<String, cordis_template::TemplateValue>,
            max: usize,
        ) -> Result<Vec<u8>, String> {
            if props.is_empty() {
                return Ok(Vec::new());
            }
            let enc = encode_postcard(props).map_err(|e| e.to_string())?;
            if enc.len() > max {
                return Err(format!(
                    "SSR props encoded payload ({} bytes) exceeds maximum allowed ({max} bytes)",
                    enc.len()
                ));
            }
            Ok(enc)
        }
        #[cfg(feature = "template-bridge")]
        pub fn render_fragment_typed(
            &self,
            fragment: String,
            path: String,
            props: HashMap<String, cordis_template::TemplateValue>,
            max: usize,
        ) -> BoxFuture<'static, Result<RenderFragmentResponse, String>> {
            let b = self.clone();
            Box::pin(async move {
                let props = Self::encode_props(&props, max)?;
                b.render_fragment_bytes(RenderFragmentRequest {
                    fragment,
                    path,
                    props,
                })
                .await
            })
        }
        #[cfg(not(feature = "template-bridge"))]
        pub(crate) fn render_fragment_typed(
            &self,
            req: RenderFragmentRequest,
        ) -> BoxFuture<'static, Result<RenderFragmentResponse, String>> {
            self.render_fragment_bytes(req)
        }
        pub(crate) fn render_template_bytes(
            &self,
            req: RenderTemplateRequest,
        ) -> BoxFuture<'static, Result<RenderTemplateResponse, String>> {
            let b = self.clone();
            Box::pin(async move {
                if req.template_id.trim().is_empty() {
                    return Err("ssr template_id must be non-empty".into());
                }
                let r = read(&b.template_renderer).clone().ok_or_else(|| {
                    "no host template renderer registered on SsrBridge".to_owned()
                })?;
                let resp = r(req).await?;
                if resp.html.len() > b.max_output_bytes {
                    return Err(format!(
                        "rendered template exceeds MAX_OUTPUT limit ({} > {} bytes)",
                        resp.html.len(),
                        b.max_output_bytes
                    ));
                }
                Ok(resp)
            })
        }
        #[cfg(feature = "template-bridge")]
        pub fn render_template_typed(
            &self,
            template_id: String,
            props: HashMap<String, cordis_template::TemplateValue>,
            max: usize,
        ) -> BoxFuture<'static, Result<RenderTemplateResponse, String>> {
            let b = self.clone();
            Box::pin(async move {
                if template_id.trim().is_empty() {
                    return Err("ssr template_id must be non-empty".into());
                }
                if let Some(svc) = read(&b.template_service).clone() {
                    let html = svc
                        .render(&template_id, &props)
                        .map_err(|e| e.to_string())?
                        .html;
                    if html.len() > b.max_output_bytes {
                        return Err(format!(
                            "rendered template exceeds MAX_OUTPUT limit ({} > {} bytes)",
                            html.len(),
                            b.max_output_bytes
                        ));
                    }
                    return Ok(RenderTemplateResponse { html });
                }
                let props = Self::encode_props(&props, max)?;
                b.render_template_bytes(RenderTemplateRequest { template_id, props })
                    .await
            })
        }
        #[cfg(not(feature = "template-bridge"))]
        pub(crate) fn render_template_typed(
            &self,
            req: RenderTemplateRequest,
        ) -> BoxFuture<'static, Result<RenderTemplateResponse, String>> {
            self.render_template_bytes(req)
        }
    }
    impl cordis_ssr::AsyncRenderHeadHook for SsrBridge {
        fn render_head_async<'a>(
            &'a self,
            info: &'a cordis_ssr::PageInfo,
        ) -> BoxFuture<'a, Vec<cordis_ssr::Html>> {
            Box::pin(async move {
                self.collect_head_elements(info)
                    .await
                    .into_iter()
                    .map(cordis_ssr::HeadElement::into_html)
                    .collect()
            })
        }
    }
    pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
        let b = bridge.clone();
        WasmRpcService::new_dispatch(SERVICE_SSR, move |caller, m, p| {
            let c = caller.as_ref();
            match m {
                "render_fragment" => {
                    let b = b.clone();
                    WasmRpcOutput::Future(Box::pin(async move {
                        let req: RenderFragmentRequest =
                            decode_postcard(&p).map_err(|e| e.to_string())?;
                        encode_postcard(&b.render_fragment_bytes(req).await?)
                            .map_err(|e| e.to_string())
                    }))
                }
                "render_template" => {
                    let b = b.clone();
                    WasmRpcOutput::Future(Box::pin(async move {
                        let req: RenderTemplateRequest =
                            decode_postcard(&p).map_err(|e| e.to_string())?;
                        encode_postcard(&b.render_template_bytes(req).await?)
                            .map_err(|e| e.to_string())
                    }))
                }
                "register_head_hook" => {
                    WasmRpcOutput::Ready(rpc_sync(&p, |r: RegisterHeadHookRequest| {
                        Ok(RegisterHeadHookResponse {
                            hook_id: b.register_head_hook_for_caller(
                                c,
                                r.event_name,
                                r.priority,
                            )?,
                        })
                    }))
                }
                "unregister_head_hook" => {
                    WasmRpcOutput::Ready(rpc_sync(&p, |r: UnregisterHeadHookRequest| {
                        Ok(UnregisterHeadHookResponse {
                            removed: b.unregister_head_hook_for_caller(c, r.hook_id)?,
                        })
                    }))
                }
                "register_slot_provider" => {
                    WasmRpcOutput::Ready(rpc_sync(&p, |r: RegisterSlotProviderRequest| {
                        Ok(RegisterSlotProviderResponse {
                            slot_id: b.register_slot_provider_for_caller(
                                c,
                                r.slot_name,
                                r.source,
                                r.priority,
                            )?,
                        })
                    }))
                }
                "unregister_slot_provider" => {
                    WasmRpcOutput::Ready(rpc_sync(&p, |r: UnregisterSlotProviderRequest| {
                        Ok(UnregisterSlotProviderResponse {
                            removed: b.unregister_slot_provider_for_caller(c, r.slot_id)?,
                        })
                    }))
                }
                _ => WasmRpcOutput::Ready(Err(unknown_method(SERVICE_SSR, m))),
            }
        })
        .with_typed_ssr(bridge)
    }
    #[cfg(feature = "template-bridge")]
    pub fn config_entries_to_template_map_bounded(
        entries: &[WasmConfigEntry],
        max_nodes: usize,
        max_bytes: usize,
    ) -> Result<HashMap<String, cordis_template::TemplateValue>, String> {
        crate::host::convert_flat_entries(entries, max_nodes, max_bytes, "template props")
    }
    #[cfg(feature = "template-bridge")]
    pub fn config_entries_to_template_map(
        entries: &[WasmConfigEntry],
    ) -> Result<HashMap<String, cordis_template::TemplateValue>, String> {
        config_entries_to_template_map_bounded(
            entries,
            DEFAULT_MAX_TEMPLATE_CONFIG_NODES,
            DEFAULT_MAX_TEMPLATE_CONFIG_BYTES,
        )
    }
}
#[cfg(feature = "ssr-bridge")]
pub use ssr::*;
