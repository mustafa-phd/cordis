//! HTTP and WebSocket reverse-proxy middleware (`server:proxy`) for `cordis-server`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cordis_http::ssrf::is_blocked_hostname;
pub use cordis_http::ssrf::{is_private_ip, is_private_ipv4, is_private_ipv6};
pub use cordis_http::wire::is_scheme_only;
use cordis_http::{HeaderPatch, HttpHeaders};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::Headers;
pub use crate::http_util::{HOP_BY_HOP_HEADERS, is_valid_http_token as is_valid_header_name};

pub const RESERVED_REQUEST_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "expect",
];

pub const WS_HANDSHAKE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "expect",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-accept",
    "content-length",
];

pub const RESERVED_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyError {
    InvalidTarget(String),
    InvalidHeaderName(String),
    ReservedHeaderMapping {
        name: String,
        source: String,
        reserved: String,
    },
    IsolatedCookieMapping {
        name: String,
        source: String,
    },
    Server(String),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget(t) => write!(f, "Invalid proxy target {t:?}"),
            Self::InvalidHeaderName(n) => write!(f, "Invalid header name {n:?}"),
            Self::ReservedHeaderMapping {
                name,
                source,
                reserved,
            } => write!(
                f,
                "Invalid requestHeaders mapping \"{name}\" from \"{source}\": \"{reserved}\" is reserved by the proxy."
            ),
            Self::IsolatedCookieMapping { name, source } => write!(
                f,
                "Invalid requestHeaders mapping \"{name}\" from \"{source}\": isolateOrigin filters the incoming Cookie header."
            ),
            Self::Server(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ProxyError {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub target: String,
    pub isolate_origin: bool,
    pub allow_private_targets: bool,
    pub request_headers: BTreeMap<String, String>,
}

impl ProxyConfig {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            ..Self::default()
        }
    }
    pub fn with_isolate_origin(mut self, isolate_origin: bool) -> Self {
        self.isolate_origin = isolate_origin;
        self
    }
    pub fn with_allow_private_targets(mut self, allow_private_targets: bool) -> Self {
        self.allow_private_targets = allow_private_targets;
        self
    }
    pub fn with_request_header(
        mut self,
        name: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        self.request_headers.insert(name.into(), source.into());
        self
    }

    pub fn validate(&self) -> Result<(), ProxyError> {
        if !is_valid_target(&self.target) {
            return Err(ProxyError::InvalidTarget(self.target.clone()));
        }
        for (name, source) in &self.request_headers {
            if !is_valid_header_name(name) {
                return Err(ProxyError::InvalidHeaderName(name.clone()));
            }
            if !is_valid_header_name(source) {
                return Err(ProxyError::InvalidHeaderName(source.clone()));
            }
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

pub fn is_valid_target(target: &str) -> bool {
    if target.is_empty() {
        return true;
    }
    let lower = target.to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("http:")
        .or_else(|| lower.strip_prefix("https:"))
    else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(after) = rest.strip_prefix("//") else {
        return false;
    };
    !after.contains('?')
        && !after.contains('#')
        && after.find('/').is_some_and(|i| i > 0)
        && after.ends_with('/')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetKind {
    Any,
    Scheme(String),
    Prefix {
        base_href: String,
        decoded_base_href: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub target: String,
    pub target_kind: TargetKind,
    pub isolate_origin: bool,
    pub allow_private_targets: bool,
    pub header_sources: BTreeMap<String, String>,
    pub skip_passthrough: BTreeSet<String>,
}

impl Policy {
    pub fn new(config: &ProxyConfig) -> Result<Self, ProxyError> {
        config.validate()?;
        let target_kind = if config.target.is_empty() {
            TargetKind::Any
        } else if is_scheme_only(&config.target) {
            TargetKind::Scheme(config.target[..config.target.len() - 1].to_ascii_lowercase())
        } else {
            let base = Url::parse(&config.target)
                .map_err(|_| ProxyError::InvalidTarget(config.target.clone()))?;
            let decoded_base_href = decode_separator_url(&base)
                .ok_or_else(|| ProxyError::InvalidTarget(config.target.clone()))?;
            TargetKind::Prefix {
                base_href: base.as_str().to_owned(),
                decoded_base_href,
            }
        };

        let mut header_sources = BTreeMap::new();
        for (name, source) in &config.request_headers {
            let (output, input) = (name.to_ascii_lowercase(), source.to_ascii_lowercase());
            for reserved in [&output, &input] {
                if RESERVED_REQUEST_HEADERS.contains(&reserved.as_str()) {
                    return Err(ProxyError::ReservedHeaderMapping {
                        name: name.clone(),
                        source: source.clone(),
                        reserved: reserved.clone(),
                    });
                }
            }
            if input == "cookie" && config.isolate_origin {
                return Err(ProxyError::IsolatedCookieMapping {
                    name: name.clone(),
                    source: source.clone(),
                });
            }
            header_sources.insert(output, input);
        }

        let mut skip_passthrough = BTreeSet::new();
        for (k, v) in &header_sources {
            skip_passthrough.insert(k.clone());
            skip_passthrough.insert(v.clone());
        }
        if config.isolate_origin {
            skip_passthrough.insert("cookie".to_owned());
        }
        Ok(Self {
            target: config.target.clone(),
            target_kind,
            isolate_origin: config.isolate_origin,
            allow_private_targets: config.allow_private_targets,
            header_sources,
            skip_passthrough,
        })
    }

    pub fn contains(&self, url: &Url) -> bool {
        match &self.target_kind {
            TargetKind::Any => self.allow_private_targets || !is_blocked_url_host(url),
            TargetKind::Scheme(scheme) => {
                url.scheme() == scheme && (self.allow_private_targets || !is_blocked_url_host(url))
            }
            TargetKind::Prefix {
                base_href,
                decoded_base_href,
            } => {
                matches_prefix_boundary(url.as_str(), base_href)
                    && decode_separator_url(url)
                        .is_some_and(|d| matches_prefix_boundary(&d, decoded_base_href))
            }
        }
    }

    pub fn locate(
        &self,
        req_path: &str,
        req_url: &str,
        prefix: &str,
        allowed_schemes: &[&str],
    ) -> Option<Url> {
        let base = req_path.strip_prefix(prefix).unwrap_or(req_path);
        let stripped = base.strip_prefix('/').unwrap_or(base);
        let suffix = req_url.get(req_path.len()..).unwrap_or("");
        let url = Url::parse(&format!("{}{}{}", self.target, stripped, suffix)).ok()?;
        (self.contains(&url) && allowed_schemes.contains(&url.scheme())).then_some(url)
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

pub fn replace_encoded_separators(pathname: &str) -> String {
    let bytes = pathname.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let mut j = i + 1;
            while j + 1 < bytes.len() && bytes[j] == b'2' && bytes[j + 1] == b'5' {
                j += 2;
            }
            if j + 1 < bytes.len() {
                match (bytes[j], bytes[j + 1].to_ascii_lowercase()) {
                    (b'2', b'f') | (b'5', b'c') => {
                        out.push('/');
                        i = j + 2;
                        continue;
                    }
                    (b'2', b'e') => {
                        out.push('.');
                        i = j + 2;
                        continue;
                    }
                    _ => {}
                }
            }
            out.push_str(&pathname[i..j]);
            i = j;
            continue;
        }
        let ch = pathname[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn matches_prefix_boundary(candidate: &str, prefix: &str) -> bool {
    !prefix.is_empty()
        && candidate.strip_prefix(prefix).is_some_and(|rest| {
            prefix.ends_with('/') || rest.is_empty() || rest.starts_with(['/', '?', '#'])
        })
}

fn is_blocked_url_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(v4)) => is_private_ipv4(v4),
        Some(Host::Ipv6(v6)) => is_private_ipv6(v6),
        Some(Host::Domain(d)) => is_blocked_hostname(d),
        None => true,
    }
}

fn decode_separator_url(url: &Url) -> Option<String> {
    let origin = url.origin().ascii_serialization();
    if origin == "null" {
        return None;
    }
    Url::parse(&format!(
        "{origin}{}",
        replace_encoded_separators(url.path())
    ))
    .ok()
    .map(|u| u.as_str().to_owned())
}

#[inline]
fn is_hop_by_hop(lower: &str) -> bool {
    matches!(
        lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

#[derive(Clone, Copy)]
enum ReservedKind<'a> {
    Request,
    WsHandshake,
    Response,
    Custom(&'a [&'a str]),
}

impl<'a> ReservedKind<'a> {
    fn from_slice(reserved: &'a [&'a str]) -> Self {
        if std::ptr::eq(reserved, RESERVED_REQUEST_HEADERS) {
            Self::Request
        } else if std::ptr::eq(reserved, WS_HANDSHAKE_HEADERS) {
            Self::WsHandshake
        } else if std::ptr::eq(reserved, RESERVED_RESPONSE_HEADERS) {
            Self::Response
        } else {
            Self::Custom(reserved)
        }
    }

    #[inline]
    fn contains_lower(self, lower: &str) -> bool {
        match self {
            Self::Request => is_hop_by_hop(lower) || matches!(lower, "host" | "expect"),
            Self::WsHandshake => {
                is_hop_by_hop(lower)
                    || matches!(
                        lower,
                        "host"
                            | "expect"
                            | "sec-websocket-key"
                            | "sec-websocket-version"
                            | "sec-websocket-extensions"
                            | "sec-websocket-accept"
                            | "content-length"
                    )
            }
            Self::Response => {
                is_hop_by_hop(lower) || matches!(lower, "content-encoding" | "content-length")
            }
            Self::Custom(list) => list.iter().any(|r| r.eq_ignore_ascii_case(lower)),
        }
    }
}

struct BlockedHeaderFilter<'a> {
    reserved: ReservedKind<'a>,
    conn_stack: [&'a str; 16],
    conn_stack_len: usize,
    conn_overflow: Vec<&'a str>,
}

impl<'a> BlockedHeaderFilter<'a> {
    fn new<I: IntoIterator<Item = (&'a str, &'a str)>>(
        headers: I,
        reserved: &'a [&'a str],
    ) -> Self {
        let mut f = Self {
            reserved: ReservedKind::from_slice(reserved),
            conn_stack: [""; 16],
            conn_stack_len: 0,
            conn_overflow: Vec::new(),
        };
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("connection") {
                for tok in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                    if f.conn_stack_len < 16 {
                        f.conn_stack[f.conn_stack_len] = tok;
                        f.conn_stack_len += 1;
                    } else {
                        f.conn_overflow.push(tok);
                    }
                }
            }
        }
        f
    }

    #[inline]
    fn is_blocked_lower(&self, lower: &str) -> bool {
        self.reserved.contains_lower(lower)
            || self.conn_stack[..self.conn_stack_len]
                .iter()
                .any(|t| t.eq_ignore_ascii_case(lower))
            || self
                .conn_overflow
                .iter()
                .any(|t| t.eq_ignore_ascii_case(lower))
    }
}

pub fn get_blocked_headers<'a, I: IntoIterator<Item = (&'a str, &'a str)>>(
    headers: I,
    reserved: &[&str],
) -> BTreeSet<String> {
    crate::http_util::collect_blocked_headers(headers, reserved)
}

pub fn forward_request_headers(
    incoming: &Headers,
    policy: &Policy,
    reserved: &[&str],
) -> HeaderPatch {
    let blocked = BlockedHeaderFilter::new(incoming.iter(), reserved);
    let mut patch = HeaderPatch::new();
    for (name, value) in incoming.iter() {
        if !blocked.is_blocked_lower(name) && !policy.skip_passthrough.contains(name) {
            patch = patch.append(name, value);
        }
    }
    for (output, source) in &policy.header_sources {
        if !blocked.is_blocked_lower(output)
            && !blocked.is_blocked_lower(source)
            && let Some(value) = incoming.get_cow(source)
        {
            patch = patch.set(output.clone(), value.into_owned());
        }
    }
    patch
}

pub fn filter_response_headers(upstream: &HttpHeaders, isolate_origin: bool) -> Headers {
    let blocked = BlockedHeaderFilter::new(upstream.iter(), RESERVED_RESPONSE_HEADERS);
    let mut headers = Headers::new();
    for (name, value) in upstream.iter() {
        let lower: Cow<'_, str> = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        if !blocked.is_blocked_lower(&lower) {
            headers.append(lower.into_owned(), value);
        }
    }
    if isolate_origin {
        headers.delete("set-cookie");
        headers.delete("clear-site-data");
        headers.append("content-security-policy", "sandbox");
        headers.set("x-content-type-options", "nosniff");
    }
    headers
}

#[inline]
pub const fn sanitize_ws_close_code(code: u16) -> u16 {
    if code == 1000 || (code >= 3000 && code <= 4999) {
        code
    } else {
        1000
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, RwLock};

    use cordis_core::Context;
    use cordis_core::lock::{read, write};
    use cordis_http::{
        BodyChunk as ClientBodyChunk, Http, HttpConfig, HttpError as ClientHttpError,
        HttpErrorCode, RedirectMode, RequestBody, RequestConfig, SsrfDnsCache, WebSocketInit,
        WsMessage as ClientWsMessage,
    };
    use futures_util::StreamExt;

    use crate::body::{BodyChunk as ServerBodyChunk, BoxChunkStream, NativeIncomingBody};
    use crate::{
        HttpMiddleware, HttpResponseData, HttpRoute, RouteOptions, Server, ServerError,
        WsAcceptOptions, WsMessage, WsOptionsHandler, WsRoute, WsSendError,
    };

    use super::{
        Policy, ProxyConfig, ProxyError, RESERVED_REQUEST_HEADERS, TargetKind,
        WS_HANDSHAKE_HEADERS, filter_response_headers, forward_request_headers,
        sanitize_ws_close_code,
    };

    const WS_RELAY_CHANNEL_CAPACITY: usize = 256;

    pub struct ProxyHandle {
        policy: Arc<RwLock<Arc<Policy>>>,
        pub http_route: Arc<HttpRoute>,
        pub ws_route: Arc<WsRoute>,
    }

    impl ProxyHandle {
        pub fn update(&self, config: ProxyConfig) -> Result<(), ProxyError> {
            *write(&self.policy) = Arc::new(Policy::new(&config)?);
            Ok(())
        }
        pub fn policy(&self) -> Arc<Policy> {
            Arc::clone(&read(&self.policy))
        }
        pub fn dispose(&self) {
            self.http_route.dispose();
            self.ws_route.dispose();
        }
    }

    fn map_upstream_error(err: &ClientHttpError) -> HttpResponseData {
        if err.code() == Some(HttpErrorCode::ConfigError) && err.message().contains("SSRF blocked:")
        {
            HttpResponseData::empty(400).with_status_text("Bad Request")
        } else if err.code() == Some(HttpErrorCode::Timeout) {
            HttpResponseData::empty(504).with_status_text("Gateway Timeout")
        } else {
            HttpResponseData::empty(502).with_status_text("Bad Gateway")
        }
    }

    pub fn register(ctx: &Context, config: ProxyConfig) -> Result<ProxyHandle, ProxyError> {
        let policy_cell = Arc::new(RwLock::new(Arc::new(Policy::new(&config)?)));
        let server = ctx
            .get_named::<Server>("std:server")
            .ok_or_else(|| ProxyError::Server("std:server service is not registered".to_owned()))?;
        let http = ctx
            .get_named::<Http>("std:http")
            .ok_or_else(|| ProxyError::Server("std:http service is not registered".to_owned()))?
            .for_context(ctx);
        let prefix = server.resolve_intercept().path.unwrap_or_default();
        let dns_cache = SsrfDnsCache::new();

        let (hp, hpre, hhttp, hdns) = (
            Arc::clone(&policy_cell),
            prefix.clone(),
            http.clone(),
            dns_cache.clone(),
        );
        let http_handler: HttpMiddleware =
            Arc::new(move |req, res, _next| {
                let (policy_cell, prefix, http, dns_cache) =
                    (Arc::clone(&hp), hpre.clone(), hhttp.clone(), hdns.clone());
                Box::pin(async move {
                    let policy = Arc::clone(&read(&policy_cell));
                    let Some(url) =
                        policy.locate(req.path(), req.url(), &prefix, &["http", "https"])
                    else {
                        return Ok(Some(
                            HttpResponseData::empty(400).with_status_text("Bad Request"),
                        ));
                    };
                    let enforce_ssrf = !policy.allow_private_targets
                        && !matches!(policy.target_kind, TargetKind::Prefix { .. });
                    let pinned_addrs = if enforce_ssrf {
                        match dns_cache.resolve_url(&url).await {
                            Ok(addrs) => Some(addrs.to_vec()),
                            Err(_) => {
                                return Ok(Some(
                                    HttpResponseData::empty(400).with_status_text("Bad Request"),
                                ));
                            }
                        }
                    } else {
                        None
                    };

                    let exceeded = Arc::new(AtomicBool::new(false));
                    let body =
                        match req.take_native_body().await? {
                            NativeIncomingBody::Empty => RequestBody::Empty,
                            NativeIncomingBody::Buffered(bytes) => RequestBody::bytes(bytes),
                            NativeIncomingBody::Stream(stream) => {
                                let flag = Arc::clone(&exceeded);
                                RequestBody::ntex_stream(stream.map(move |item| match item {
                            Ok(ServerBodyChunk::Ntex(b)) => Ok(ClientBodyChunk::Ntex(b)),
                            Ok(ServerBodyChunk::Bytes(b)) => Ok(ClientBodyChunk::Bytes(b)),
                            Err(err) => {
                                if matches!(err, ServerError::Http(ref he) if he.status == 413) {
                                    flag.store(true, Ordering::Release);
                                }
                                Err(ClientHttpError::new(
                                    err.to_string(),
                                    Some(HttpErrorCode::Aborted),
                                    None, None, None, None, None,
                                ))
                            }
                        }))
                            }
                        };

                    let mut req_cfg = RequestConfig::new();
                    req_cfg.method = Some(req.method().to_owned());
                    req_cfg.redirect = RedirectMode::Manual;
                    req_cfg.body = body;
                    req_cfg.pinned_addrs = pinned_addrs;
                    req_cfg.block_private_ips = enforce_ssrf;
                    req_cfg.config = HttpConfig {
                        headers: req.with_headers(|h| {
                            forward_request_headers(h, &policy, RESERVED_REQUEST_HEADERS)
                        }),
                        ..HttpConfig::default()
                    };

                    let upstream_resp = match http.request(url.as_str(), req_cfg).await {
                        Ok(_) if exceeded.load(Ordering::Acquire) => {
                            return Err(crate::HttpError::payload_too_large().into());
                        }
                        Ok(resp) => resp,
                        Err(_) if exceeded.load(Ordering::Acquire) => {
                            return Err(crate::HttpError::payload_too_large().into());
                        }
                        Err(err) => return Ok(Some(map_upstream_error(&err))),
                    };

                    let mut headers =
                        filter_response_headers(&upstream_resp.headers, policy.isolate_origin);
                    if upstream_resp.headers.get("content-encoding").is_none()
                        && upstream_resp.headers.get("transfer-encoding").is_none()
                        && let Some(cl) = upstream_resp.headers.get("content-length")
                    {
                        headers.set("content-length", cl);
                    }
                    res.set_status(upstream_resp.status);
                    res.set_status_text(upstream_resp.status_text.clone());
                    res.with_headers_mut(|h| headers.iter().for_each(|(k, v)| h.append(k, v)));
                    let mapped: BoxChunkStream =
                        Box::pin(upstream_resp.chunk_stream().map(|item| match item {
                            Ok(ClientBodyChunk::Ntex(b)) => Ok(ServerBodyChunk::Ntex(b)),
                            Ok(ClientBodyChunk::Bytes(b)) => Ok(ServerBodyChunk::Bytes(b)),
                            Err(err) => Err(ServerError::internal(format!(
                                "upstream stream error: {err}"
                            ))),
                        }));
                    res.set_body_chunk_stream(mapped);
                    Ok(None)
                })
            });
        let http_route = server
            .all(ctx, "{/*path}", http_handler, RouteOptions::new())
            .map_err(|e| ProxyError::Server(e.to_string()))?;

        let (wp, ws_max_payload) = (Arc::clone(&policy_cell), server.ws_config().max_payload);
        let ws_handler: WsOptionsHandler = Arc::new(move |req, accept| {
            let (policy_cell, prefix, http, dns_cache) = (
                Arc::clone(&wp),
                prefix.clone(),
                http.clone(),
                dns_cache.clone(),
            );
            Box::pin(async move {
                let policy = Arc::clone(&read(&policy_cell));
                let Some(mut ws_url) = policy.locate(
                    req.path(),
                    req.url(),
                    &prefix,
                    &["http", "https", "ws", "wss"],
                ) else {
                    return Ok(Some(
                        HttpResponseData::empty(400).with_status_text("Bad Request"),
                    ));
                };
                match ws_url.scheme() {
                    "http" => {
                        let _ = ws_url.set_scheme("ws");
                    }
                    "https" => {
                        let _ = ws_url.set_scheme("wss");
                    }
                    _ => {}
                }
                let enforce_ssrf = !policy.allow_private_targets
                    && !matches!(policy.target_kind, TargetKind::Prefix { .. });
                let pinned_addrs = if enforce_ssrf {
                    match dns_cache.resolve_url(&ws_url).await {
                        Ok(addrs) => Some(addrs.to_vec()),
                        Err(_) => {
                            return Ok(Some(
                                HttpResponseData::empty(400).with_status_text("Bad Request"),
                            ));
                        }
                    }
                } else {
                    None
                };
                let ws_init = WebSocketInit {
                    max_payload: Some(ws_max_payload),
                    channel_capacity: Some(WS_RELAY_CHANNEL_CAPACITY),
                    pinned_addrs,
                    block_private_ips: enforce_ssrf,
                    ..WebSocketInit::default()
                };
                let override_cfg = HttpConfig {
                    headers: req.with_headers(|h| {
                        forward_request_headers(h, &policy, WS_HANDSHAKE_HEADERS)
                    }),
                    ..HttpConfig::default()
                };
                let Ok(upstream) = http.ws_with_init(ws_url.as_str(), ws_init, Some(override_cfg))
                else {
                    return Ok(Some(
                        HttpResponseData::empty(502).with_status_text("Bad Gateway"),
                    ));
                };
                let open_info = match upstream.ready().await {
                    Ok(info) => info,
                    Err(err) => return Ok(Some(map_upstream_error(&err))),
                };
                let mut opts = WsAcceptOptions::new();
                if let Some(proto) = open_info.protocol {
                    opts = opts.with_protocol(proto);
                }
                let downstream = match accept(opts).await {
                    Ok(ds) => ds,
                    Err(err) => {
                        upstream.close(1000, "");
                        return Err(err);
                    }
                };
                let (up_msg, ds_msg) = (upstream.clone(), downstream.clone());
                downstream.on_message(move |msg| {
                    let cm = match msg {
                        WsMessage::Text(t) => ClientWsMessage::Text(t),
                        WsMessage::Binary(b) => ClientWsMessage::Binary(b),
                    };
                    if let Err(err) = up_msg.send(cm)
                        && err.message().contains("queue full")
                    {
                        ds_msg.close(Some(1013), Some("upstream backpressure".to_owned()));
                    }
                });
                let up_close = upstream.clone();
                downstream.on_close(move |code, reason| {
                    up_close.close(sanitize_ws_close_code(code.unwrap_or(1000)), &reason);
                });
                let ds_reader = downstream.clone();
                ntex::rt::spawn(async move {
                    let mut closed = false;
                    while let Some(item) = upstream.recv().await {
                        match item {
                            Ok(ClientWsMessage::Text(t)) => {
                                if let Err(WsSendError::Closed) = ds_reader.send_text_async(t).await
                                {
                                    closed = true;
                                    break;
                                }
                            }
                            Ok(ClientWsMessage::Binary(b)) => {
                                if let Err(WsSendError::Closed) =
                                    ds_reader.send_binary_async(b).await
                                {
                                    closed = true;
                                    break;
                                }
                            }
                            Ok(ClientWsMessage::Ping(_) | ClientWsMessage::Pong(_)) => {}
                            Ok(ClientWsMessage::Close { code, reason }) => {
                                ds_reader.close(
                                    Some(sanitize_ws_close_code(code)),
                                    (!reason.is_empty()).then_some(reason),
                                );
                                closed = true;
                                break;
                            }
                            Err(err) => {
                                let (c, r) = if err.message().contains("too large")
                                    || err.message().contains("too big")
                                {
                                    (1009, "Message too big")
                                } else {
                                    (1011, "upstream error")
                                };
                                ds_reader.close(Some(c), Some(r.to_owned()));
                                closed = true;
                                break;
                            }
                        }
                    }
                    if !closed {
                        ds_reader.close(Some(1000), None);
                    }
                });
                Ok(None)
            })
        });
        let ws_route = server
            .ws_with_options(ctx, "{/*path}", ws_handler, RouteOptions::new())
            .map_err(|e| ProxyError::Server(e.to_string()))?;

        Ok(ProxyHandle {
            policy: policy_cell,
            http_route,
            ws_route,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{ProxyHandle, register};
