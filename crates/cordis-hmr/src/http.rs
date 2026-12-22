use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, blake3_hash};
use cordis_core::{encode_hex_lower, hex_nibble};
use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie};
use cordis_server::sse::SseEvent;
use futures_util::stream;
use ntex::http::StatusCode;
use ntex::util::Bytes;
use ntex::web;
use serde::Serialize;
use tokio::sync::broadcast;
use url::{Host, Url};

use crate::protocol::{
    HmrErrorEnvelope, HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, POSTCARD_CONTENT_TYPE,
    ReloadEvent, SSE_CONTENT_TYPE, decode_postcard, encode_postcard, encode_postcard_frame,
};
use crate::watcher::{SharedHmrEvent, WasmHmr, now_epoch_ms};

pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";
pub const HMR_STATUS_ROUTE: &str = "/hmr/status";
pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";
pub const HMR_CLIENT_ROUTE: &str = "/hmr/client.js";
pub const HMR_SESSION_COOKIE_NAME: &str = "cordis_hmr_session";
pub const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

const MAX_HOST_HEADER_BYTES: usize = 128;
const MAX_ORIGIN_HEADER_BYTES: usize = 128;
const MAX_REFERER_HEADER_BYTES: usize = 2048;
const MAX_SEC_FETCH_SITE_BYTES: usize = 32;
const MAX_AUTHORIZATION_HEADER_BYTES: usize = 4096;
const MAX_CONTENT_TYPE_HEADER_BYTES: usize = 256;
const MAX_ACCEPT_HEADER_BYTES: usize = 512;
const MAX_LAST_EVENT_ID_BYTES: usize = 128;
const MAX_QUERY_STRING_BYTES: usize = 2048;
const MAX_QUERY_PAIRS: usize = 64;
#[doc(hidden)]
pub const MAX_COOKIE_HEADER_BYTES: usize = 4096;
#[doc(hidden)]
pub const MAX_COOKIE_PAIRS: usize = 64;

/// Returns a loopback-only (`127.0.0.1`) [`SocketAddr`] for binding the HMR control server.
pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventWireFormat {
    Sse,
    Postcard,
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmrCookieError {
    InvalidValue,
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseFormatError {
    InvalidEventName,
    InvalidEventId,
}

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLastEventId {
    pub epoch: Option<String>,
    pub seq: u64,
}

/// Optional loopback-only `ntex` control and event-stream endpoint for [`WasmHmr`].
#[derive(Clone)]
pub struct HmrHttpControl {
    hmr: WasmHmr,
    auth_token: Arc<str>,
    auth_token_digest: [u8; 32],
}

impl HmrHttpControl {
    /// Creates a new [`HmrHttpControl`] with a fresh cryptographically random 32-byte bearer token.
    pub fn new(hmr: WasmHmr) -> Self {
        Self::with_token(hmr, generate_ephemeral_token())
    }

    /// Creates a new [`HmrHttpControl`] using an explicit bearer `token`.
    pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
        let token = token.into();
        let auth_token_digest = *blake3_hash(token.as_bytes()).as_bytes();
        Self {
            hmr,
            auth_token: Arc::from(token),
            auth_token_digest,
        }
    }

    /// Returns the bearer token required in `Authorization: Bearer <token>` requests.
    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    /// Returns a reference to the underlying [`WasmHmr`] manager.
    pub fn hmr(&self) -> &WasmHmr {
        &self.hmr
    }

    /// Handles a single `ntex` HTTP request for `/hmr/client.js`, `/hmr/reload`, `/hmr/status`, or `/hmr/events`.
    pub async fn handle_ntex_request(
        &self,
        req: &web::HttpRequest,
        body: Bytes,
    ) -> web::HttpResponse {
        if let Err(rejected) = validate_loopback_guard(req) {
            return rejected;
        }
        match (req.method().as_str(), req.path()) {
            ("GET", HMR_CLIENT_ROUTE) => self.handle_client_js(req, false),
            ("HEAD", HMR_CLIENT_ROUTE) => self.handle_client_js(req, true),
            ("GET", HMR_EVENTS_ROUTE) => {
                let format = negotiate_wire_format(req);
                let authorized = self.has_valid_bearer(req)
                    || (format == EventWireFormat::Sse && self.has_valid_cookie(req));
                if !authorized {
                    return unauthorized_response();
                }
                self.handle_events(req, format)
            }
            ("POST", HMR_RELOAD_ROUTE) => {
                if !self.has_valid_bearer(req) {
                    return unauthorized_response();
                }
                self.handle_reload(req, body).await
            }
            ("GET", HMR_STATUS_ROUTE) => {
                if !self.has_valid_bearer(req) {
                    return unauthorized_response();
                }
                postcard_response(StatusCode::OK, &self.hmr.status())
            }
            _ => {
                if !self.has_valid_bearer(req) {
                    return unauthorized_response();
                }
                postcard_response(
                    StatusCode::NOT_FOUND,
                    &HmrErrorEnvelope::new("not_found", "unknown HMR control route"),
                )
            }
        }
    }

    fn verify_token(&self, provided: &str) -> bool {
        !self.auth_token.is_empty()
            && !provided.is_empty()
            && Blake3Hash::from_bytes(self.auth_token_digest) == blake3_hash(provided.as_bytes())
    }

    fn has_valid_bearer(&self, req: &web::HttpRequest) -> bool {
        single_header_str(req, "authorization", MAX_AUTHORIZATION_HEADER_BYTES)
            .and_then(|raw| {
                let s = raw.trim();
                (s.len() >= 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("bearer "))
                    .then(|| &s[7..])
            })
            .is_some_and(|tok| self.verify_token(tok))
    }

    fn has_valid_cookie(&self, req: &web::HttpRequest) -> bool {
        if self.auth_token.is_empty() {
            return false;
        }
        let (mut total_bytes, mut total_pairs) = (0usize, 0usize);
        for value in req.headers().get_all("cookie") {
            total_bytes = total_bytes.saturating_add(value.as_bytes().len());
            if total_bytes > MAX_COOKIE_HEADER_BYTES {
                return false;
            }
            let Ok(raw) = value.to_str() else {
                return false;
            };
            if let Some(found) =
                scan_cookie_header_for_name(raw, HMR_SESSION_COOKIE_NAME, &mut total_pairs)
            {
                return self.verify_token(found);
            }
            if total_pairs > MAX_COOKIE_PAIRS {
                return false;
            }
        }
        false
    }

    fn handle_client_js(&self, req: &web::HttpRequest, head_only: bool) -> web::HttpResponse {
        if self.auth_token.is_empty() {
            return unauthorized_response();
        }
        let Ok(set_cookie) = format_hmr_session_cookie(&self.auth_token) else {
            return postcard_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &HmrErrorEnvelope::new(
                    "invalid_session_cookie",
                    "HMR auth token cannot be encoded as an RFC 6265 cookie",
                ),
            );
        };
        if head_only {
            let mut resp = web::HttpResponse::NoContent();
            resp.set_header("cache-control", "no-store")
                .set_header("set-cookie", set_cookie);
            apply_loopback_cors(&mut resp, req);
            resp.build()
        } else {
            web::HttpResponse::Ok()
                .set_header("content-type", JS_CONTENT_TYPE)
                .set_header("cache-control", "no-store")
                .set_header("set-cookie", set_cookie)
                .body(HMR_CLIENT_JS)
        }
    }

    async fn handle_reload(&self, req: &web::HttpRequest, body: Bytes) -> web::HttpResponse {
        let valid_ct = single_header_str(req, "content-type", MAX_CONTENT_TYPE_HEADER_BYTES)
            .is_some_and(|raw| {
                raw.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE)
            });
        if !valid_ct {
            return postcard_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                &HmrErrorEnvelope::new(
                    "unsupported_media_type",
                    "HMR control endpoint requires application/x-postcard",
                ),
            );
        }
        let reload_req = if body.is_empty() {
            HmrReloadRequest::default()
        } else {
            match decode_postcard::<HmrReloadRequest>(&body) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return postcard_response(
                        StatusCode::BAD_REQUEST,
                        &HmrErrorEnvelope::new("invalid_postcard", err.to_string()),
                    );
                }
            }
        };
        let results = self.hmr.reload_paths(&reload_req.paths).await;
        postcard_response(StatusCode::OK, &HmrReloadResponse { results })
    }

    fn handle_events(&self, req: &web::HttpRequest, format: EventWireFormat) -> web::HttpResponse {
        let parsed_id = parse_last_event_id(req);
        let last_epoch = parsed_id.as_ref().and_then(|p| p.epoch.as_deref());
        let last_seq = parsed_id.as_ref().map(|p| p.seq);
        let server_epoch: Arc<str> = Arc::from(self.hmr.server_epoch());

        let sub = self.hmr.subscribe_shared_with_replay(last_epoch, last_seq);

        enum InitialEvent {
            Owned(HmrEventEnvelope),
            Shared(Arc<SharedHmrEvent>),
        }

        let mk = |event| {
            InitialEvent::Owned(HmrEventEnvelope {
                seq: sub.latest_seq,
                timestamp_ms: now_epoch_ms(),
                event,
            })
        };
        let mut initial = VecDeque::with_capacity(sub.missed.len() + sub.active_errors.len() + 2);
        initial.push_back(mk(ReloadEvent::Connected {
            latest_seq: sub.latest_seq,
            server_epoch: server_epoch.to_string(),
        }));
        if sub.needs_full_reload {
            let reason = if let Some(epoch) = last_epoch
                && epoch != server_epoch.as_ref()
            {
                format!(
                    "server epoch changed (client={epoch}, current={})",
                    server_epoch.as_ref()
                )
            } else {
                format!(
                    "requested Last-Event-ID {} is out of range or was evicted from the bounded replay buffer (latest_seq={})",
                    last_seq.unwrap_or(0),
                    sub.latest_seq
                )
            };
            initial.push_back(mk(ReloadEvent::FullReload { reason }));
        } else if last_seq.is_none() {
            initial.extend(
                sub.active_errors
                    .into_iter()
                    .map(|(path, error)| mk(ReloadEvent::Failed { path, error })),
            );
        } else {
            initial.extend(sub.missed.into_iter().map(InitialEvent::Shared));
        }

        let state = (format, server_epoch, initial, sub.rx, sub.latest_seq);
        let body_stream = stream::unfold(state, |mut st| async move {
            if let Some(item) = st.2.pop_front() {
                let bytes = match item {
                    InitialEvent::Owned(env) => encode_chunk_with_epoch(st.0, Some(&st.1), &env),
                    InitialEvent::Shared(shared) => encode_shared_event_chunk(st.0, &shared),
                };
                return Some((Ok::<Bytes, std::io::Error>(bytes), st));
            }
            match st.3.recv().await {
                Ok(shared) => {
                    st.4 = shared.envelope().seq;
                    Some((Ok(encode_shared_event_chunk(st.0, &shared)), st))
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    let env = HmrEventEnvelope {
                        seq: st.4,
                        timestamp_ms: now_epoch_ms(),
                        event: ReloadEvent::FullReload {
                            reason: format!("event stream lagged behind by {skipped} message(s)"),
                        },
                    };
                    Some((Ok(encode_chunk_with_epoch(st.0, Some(&st.1), &env)), st))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        });

        let mut resp = web::HttpResponse::Ok();
        resp.set_header(
            "content-type",
            match format {
                EventWireFormat::Sse => SSE_CONTENT_TYPE,
                EventWireFormat::Postcard => POSTCARD_CONTENT_TYPE,
            },
        )
        .set_header("cache-control", "no-cache");
        apply_loopback_cors(&mut resp, req);
        resp.streaming(Box::pin(body_stream))
    }

    /// Mounts `/hmr/client.js` (`GET`, `HEAD`), `/hmr/reload` (`POST`), `/hmr/status` (`GET`),
    /// and `/hmr/events` (`GET`) onto an `ntex` [`web::ServiceConfig`].
    pub fn configure_ntex(self, cfg: &mut web::ServiceConfig) {
        macro_rules! mount {
            ($route:expr, $method:expr) => {{
                let ctrl = self.clone();
                cfg.route(
                    $route,
                    $method.to(move |req: web::HttpRequest| {
                        let c = ctrl.clone();
                        async move { c.handle_ntex_request(&req, Bytes::new()).await }
                    }),
                );
            }};
        }
        mount!(HMR_CLIENT_ROUTE, web::get());
        mount!(HMR_CLIENT_ROUTE, web::head());
        mount!(HMR_STATUS_ROUTE, web::get());
        mount!(HMR_EVENTS_ROUTE, web::get());
        let reload_ctrl = self;
        cfg.route(
            HMR_RELOAD_ROUTE,
            web::post().to(move |req: web::HttpRequest, body: Bytes| {
                let c = reload_ctrl.clone();
                async move { c.handle_ntex_request(&req, body).await }
            }),
        );
    }

    /// Binds an `ntex` HTTP server strictly on loopback (`127.0.0.1:<port>`).
    pub fn bind_loopback(self, port: u16) -> std::io::Result<ntex::server::Server> {
        let server = web::HttpServer::new(async move |_| {
            let ctrl = self.clone();
            web::App::new().configure(move |cfg| ctrl.configure_ntex(cfg))
        })
        .bind(loopback_bind_addr(port), ntex::SharedCfg::new("cordis-hmr"))?
        .run();
        Ok(server)
    }
}

// --- Security Guard, Cookie, URL & Header Helpers ---

fn apply_loopback_cors(resp: &mut web::HttpResponseBuilder, req: &web::HttpRequest) {
    if let Some(origin) = single_header_str(req, "origin", MAX_ORIGIN_HEADER_BYTES)
        .map(str::trim)
        .filter(|o| is_valid_loopback_origin(o))
    {
        resp.set_header("access-control-allow-origin", origin)
            .set_header("access-control-allow-credentials", "true")
            .set_header("vary", "Origin");
    }
}

fn validate_loopback_guard(req: &web::HttpRequest) -> Result<(), web::HttpResponse> {
    if !single_header_str(req, "host", MAX_HOST_HEADER_BYTES)
        .is_some_and(|raw| is_loopback_authority(raw.trim()))
    {
        return Err(postcard_response(
            StatusCode::FORBIDDEN,
            &HmrErrorEnvelope::new(
                "forbidden_host",
                "HMR control endpoint requires a loopback Host header (127.0.0.1, localhost, or [::1])",
            ),
        ));
    }

    let allow_same_site = matches!(
        (req.method().as_str(), req.path()),
        ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE)
    );
    let mut saw_same_site = false;
    let fetch_site_ok = req.headers().get_all("sec-fetch-site").all(|v| {
        v.as_bytes().len() <= MAX_SEC_FETCH_SITE_BYTES
            && v.to_str().is_ok_and(|raw| {
                let t = raw.trim();
                if is_allowed_sec_fetch_site(t) {
                    true
                } else if allow_same_site && t.eq_ignore_ascii_case("same-site") {
                    saw_same_site = true;
                    true
                } else {
                    false
                }
            })
    });

    let origins_ok = all_headers_match(
        req,
        "origin",
        MAX_ORIGIN_HEADER_BYTES,
        is_valid_loopback_origin,
    );
    let referers_ok = all_headers_match(
        req,
        "referer",
        MAX_REFERER_HEADER_BYTES,
        is_valid_loopback_referer,
    );
    let same_site_confirmed = !saw_same_site
        || req.headers().contains_key("origin")
        || req.headers().contains_key("referer");

    if !fetch_site_ok || !origins_ok || !referers_ok || !same_site_confirmed {
        return Err(postcard_response(
            StatusCode::FORBIDDEN,
            &HmrErrorEnvelope::new(
                "forbidden_origin",
                "HMR control endpoint rejected cross-origin or untrusted fetch metadata",
            ),
        ));
    }
    Ok(())
}

fn all_headers_match(
    req: &web::HttpRequest,
    name: &str,
    max: usize,
    pred: fn(&str) -> bool,
) -> bool {
    req.headers()
        .get_all(name)
        .all(|v| v.as_bytes().len() <= max && v.to_str().is_ok_and(|s| pred(s.trim())))
}

fn single_header_str<'a>(req: &'a web::HttpRequest, name: &str, max: usize) -> Option<&'a str> {
    let mut iter = req.headers().get_all(name);
    let value = iter.next()?;
    if iter.next().is_some() || value.as_bytes().len() > max {
        return None;
    }
    value.to_str().ok()
}

fn unauthorized_response() -> web::HttpResponse {
    postcard_response(
        StatusCode::UNAUTHORIZED,
        &HmrErrorEnvelope::new("unauthorized", "missing or invalid bearer token"),
    )
}

fn postcard_response<T: Serialize>(status: StatusCode, payload: &T) -> web::HttpResponse {
    web::HttpResponse::builder(status)
        .set_header("content-type", POSTCARD_CONTENT_TYPE)
        .body(encode_postcard(payload).unwrap_or_default())
}

#[doc(hidden)]
pub fn generate_ephemeral_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .expect("OS CSPRNG failed while generating ephemeral HMR bearer token");
    encode_hex_lower(&bytes)
}

#[doc(hidden)]
pub fn format_hmr_session_cookie(token: &str) -> Result<String, HmrCookieError> {
    if token.starts_with('"') {
        return Err(HmrCookieError::InvalidValue);
    }
    let opts = CookieOptions::new()
        .with_path(HMR_EVENTS_ROUTE)
        .with_same_site(SameSite::Strict);
    format_set_cookie(HMR_SESSION_COOKIE_NAME, token, &opts)
        .map_err(|_| HmrCookieError::InvalidValue)
}

#[doc(hidden)]
pub fn scan_cookie_header_for_name<'a>(
    header: &'a str,
    target_name: &str,
    pair_count: &mut usize,
) -> Option<&'a str> {
    if header.len() > MAX_COOKIE_HEADER_BYTES {
        return None;
    }
    for segment in header.split(';') {
        *pair_count = pair_count.saturating_add(1);
        if *pair_count > MAX_COOKIE_PAIRS {
            return None;
        }
        let Some((raw_name, raw_val)) = segment.split_once('=') else {
            continue;
        };
        if raw_name.trim_matches([' ', '\t']) == target_name {
            let mut val = raw_val.trim_matches([' ', '\t']);
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                val = &val[1..val.len() - 1];
            }
            return Some(val);
        }
    }
    None
}

#[doc(hidden)]
pub fn is_allowed_sec_fetch_site(value: &str) -> bool {
    value.eq_ignore_ascii_case("same-origin") || value.eq_ignore_ascii_case("none")
}

fn is_valid_loopback_url(raw: &str, allow_path: bool) -> bool {
    if raw.contains('\\') {
        return false;
    }
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
    {
        return false;
    }
    let after_scheme = raw.get(url.scheme().len() + 3..).unwrap_or("");
    let host_ok = match url.host() {
        Some(Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(Ipv4Addr::LOCALHOST)) => after_scheme.starts_with("127.0.0.1"),
        Some(Host::Ipv6(Ipv6Addr::LOCALHOST)) => after_scheme.starts_with("[::1]"),
        _ => false,
    };
    if !host_ok {
        return false;
    }
    allow_path
        || (url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !raw.ends_with(['/', ':', '?', '#']))
}

#[doc(hidden)]
pub fn is_valid_loopback_origin(origin: &str) -> bool {
    origin.len() <= MAX_ORIGIN_HEADER_BYTES && is_valid_loopback_url(origin, false)
}

#[doc(hidden)]
pub fn is_valid_loopback_referer(referer: &str) -> bool {
    referer.len() <= MAX_REFERER_HEADER_BYTES && is_valid_loopback_url(referer, true)
}

#[doc(hidden)]
pub fn is_loopback_authority(authority: &str) -> bool {
    !authority.is_empty()
        && authority.len() <= MAX_HOST_HEADER_BYTES
        && !authority.contains(['/', '?', '#', '@', '\\'])
        && is_valid_loopback_url(&format!("http://{authority}"), false)
}

// --- Wire Format Negotiation, Last-Event-ID, SSE & JSON Encoding ---

fn negotiate_wire_format(req: &web::HttpRequest) -> EventWireFormat {
    let is_sse = req
        .headers()
        .get("accept")
        .filter(|h| h.as_bytes().len() <= MAX_ACCEPT_HEADER_BYTES)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|accept| {
            accept
                .split(',')
                .map(|p| p.split(';').next().unwrap_or("").trim())
                .any(|m| m.eq_ignore_ascii_case(SSE_CONTENT_TYPE))
        });
    if is_sse {
        EventWireFormat::Sse
    } else {
        EventWireFormat::Postcard
    }
}

#[doc(hidden)]
pub fn parse_last_event_id_str(raw: &str) -> Option<ParsedLastEventId> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LAST_EVENT_ID_BYTES {
        return None;
    }
    if let Some((epoch, seq_str)) = trimmed.split_once(':') {
        if epoch.is_empty()
            || epoch
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return None;
        }
        Some(ParsedLastEventId {
            epoch: Some(epoch.to_owned()),
            seq: seq_str.parse().ok()?,
        })
    } else {
        Some(ParsedLastEventId {
            epoch: None,
            seq: trimmed.parse().ok()?,
        })
    }
}

#[doc(hidden)]
pub fn parse_last_event_id_query(query: &str) -> Option<ParsedLastEventId> {
    if query.is_empty() || query.len() > MAX_QUERY_STRING_BYTES {
        return None;
    }
    for (idx, segment) in query.split('&').enumerate() {
        if idx >= MAX_QUERY_PAIRS {
            return None;
        }
        if let Some(("last_event_id", raw_val)) = segment.split_once('=') {
            let decoded = percent_decode_bounded(raw_val, MAX_LAST_EVENT_ID_BYTES)?;
            return parse_last_event_id_str(&decoded);
        }
    }
    None
}

fn percent_decode_bounded(input: &str, max_bytes: usize) -> Option<String> {
    if input.len() > max_bytes.saturating_mul(3) {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(max_bytes));
    let mut i = 0;
    while i < bytes.len() {
        let b = if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            i += 3;
            (hi << 4) | lo
        } else {
            i += 1;
            bytes[i - 1]
        };
        if out.len() >= max_bytes {
            return None;
        }
        out.push(b);
    }
    String::from_utf8(out).ok()
}

fn parse_last_event_id(req: &web::HttpRequest) -> Option<ParsedLastEventId> {
    if let Some(val) = req.headers().get("last-event-id") {
        let raw = val.to_str().ok()?;
        if !raw.trim().is_empty() {
            return parse_last_event_id_str(raw);
        }
    }
    parse_last_event_id_query(req.query_string())
}

#[doc(hidden)]
pub fn encode_shared_event_chunk(format: EventWireFormat, shared: &SharedHmrEvent) -> Bytes {
    match format {
        EventWireFormat::Sse => {
            shared.sse_frame(|env| encode_sse_chunk(env, shared.server_epoch()))
        }
        EventWireFormat::Postcard => shared.postcard_frame(encode_postcard_chunk),
    }
}

#[doc(hidden)]
pub fn encode_event_chunk(format: EventWireFormat, env: &HmrEventEnvelope) -> Bytes {
    encode_chunk_with_epoch(format, None, env)
}

fn encode_chunk_with_epoch(
    format: EventWireFormat,
    server_epoch: Option<&str>,
    env: &HmrEventEnvelope,
) -> Bytes {
    match format {
        EventWireFormat::Sse => encode_sse_chunk(env, server_epoch),
        EventWireFormat::Postcard => encode_postcard_chunk(env),
    }
}

#[doc(hidden)]
pub fn format_sse_event(id: &str, event: &str, data: &str) -> Result<Vec<u8>, SseFormatError> {
    Ok(SseEvent::new()
        .id(id)
        .map_err(|_| SseFormatError::InvalidEventId)?
        .event(event)
        .map_err(|_| SseFormatError::InvalidEventName)?
        .data(data)
        .into_bytes()
        .to_vec())
}

fn encode_sse_chunk(env: &HmrEventEnvelope, server_epoch: Option<&str>) -> Bytes {
    let json = format_envelope_json(env);
    let id = match server_epoch {
        Some(epoch) if !epoch.is_empty() => format!("{epoch}:{}", env.seq),
        _ => env.seq.to_string(),
    };
    Bytes::from(format_sse_event(&id, env.event.event_type(), &json).unwrap_or_default())
}

fn encode_postcard_chunk(env: &HmrEventEnvelope) -> Bytes {
    Bytes::from(encode_postcard_frame(env).unwrap_or_default())
}

#[derive(Serialize)]
struct WireEnvelope<'a> {
    seq: u64,
    timestamp_ms: u64,
    r#type: &'static str,
    event: WireEvent<'a>,
}

#[derive(Serialize)]
struct WireError<'a> {
    phase: &'static str,
    plugin_name: &'a str,
    path: &'a str,
    message: &'a str,
    fiber_ids: &'a [u64],
}

#[derive(Serialize)]
#[serde(untagged)]
enum WireEvent<'a> {
    Connected {
        latest_seq: u64,
        server_epoch: &'a str,
    },
    FullReload {
        reason: &'a str,
    },
    Reloaded {
        path: &'a str,
        plugin_name: &'a str,
        replaced_fibers: usize,
    },
    Failed {
        path: &'a str,
        error: WireError<'a>,
    },
    Skipped {
        path: &'a str,
        reason: &'a str,
    },
    Custom {
        event: &'a str,
        payload: &'a str,
    },
    CssUpdated {
        path: &'a str,
        href: &'a str,
        timestamp_ms: u64,
    },
}

#[doc(hidden)]
pub fn format_envelope_json(env: &HmrEventEnvelope) -> String {
    let event = match &env.event {
        ReloadEvent::Connected {
            latest_seq,
            server_epoch,
        } => WireEvent::Connected {
            latest_seq: *latest_seq,
            server_epoch,
        },
        ReloadEvent::FullReload { reason } => WireEvent::FullReload { reason },
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => WireEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers: *replaced_fibers,
        },
        ReloadEvent::Failed { path, error } => WireEvent::Failed {
            path,
            error: WireError {
                phase: error.phase.as_str(),
                plugin_name: &error.plugin_name,
                path: &error.path,
                message: &error.message,
                fiber_ids: &error.fiber_ids,
            },
        },
        ReloadEvent::Skipped { path, reason } => WireEvent::Skipped { path, reason },
        ReloadEvent::Custom { event, payload } => WireEvent::Custom { event, payload },
        ReloadEvent::CssUpdated {
            path,
            href,
            timestamp_ms,
        } => WireEvent::CssUpdated {
            path,
            href,
            timestamp_ms: *timestamp_ms,
        },
    };
    sonic_rs::to_string(&WireEnvelope {
        seq: env.seq,
        timestamp_ms: env.timestamp_ms,
        r#type: env.event.event_type(),
        event,
    })
    .unwrap_or_default()
}

/// Self-contained browser HMR client and Shadow DOM error overlay served at `GET /hmr/client.js`.
/// Zero regular expressions and zero HTML-sink DOM APIs; all dynamic content uses `textContent`.
#[doc(hidden)]
pub const HMR_CLIENT_JS: &str = r##"(function () {
  "use strict";
  if (typeof window === "undefined" || typeof document === "undefined" || window.__CORDIS_HMR_CLIENT__) return;
  var listeners = new Map(), onceWrappers = new Map();
  function addListener(e, h) {
    if (typeof e !== "string" || !e || typeof h !== "function") return;
    var b = listeners.get(e); if (!b) { b = new Set(); listeners.set(e, b); } b.add(h);
  }
  function removeListener(e, h) {
    if (typeof e !== "string" || !e || typeof h !== "function") return;
    var b = listeners.get(e), om = onceWrappers.get(e);
    if (b) b.delete(h);
    if (om) { var w = om.get(h); if (w) { om.delete(h); if (b) b.delete(w); if (om.size === 0) onceWrappers.delete(e); } }
    if (b && b.size === 0) listeners.delete(e);
  }
  function addOnceListener(e, h) {
    if (typeof e !== "string" || !e || typeof h !== "function") return;
    var om = onceWrappers.get(e); if (!om) { om = new Map(); onceWrappers.set(e, om); }
    if (om.has(h)) return;
    function w(d, env) { removeListener(e, h); h(d, env); }
    om.set(h, w); addListener(e, w);
  }
  function dispatch(e, d, env) {
    var b = listeners.get(e); if (!b || b.size === 0) return;
    var s = Array.from(b);
    for (var i = 0; i < s.length; i += 1) {
      try { s[i](d, env); } catch (err) {
        if (typeof console !== "undefined" && typeof console.error === "function") console.error("[cordis-hmr] listener error for \"" + e + "\":", err);
      }
    }
  }
  window.__CORDIS_HMR_CLIENT__ = Object.freeze({ on: addListener, off: removeListener, once: addOnceListener });
  var OVERLAY_TAG = "cordis-error-overlay", STATUS_TAG = "cordis-hmr-status";
  var scriptSrc = document.currentScript && typeof document.currentScript.src === "string" ? document.currentScript.src : "";
  function resolveRoute(p) {
    if (!scriptSrc || typeof URL === "undefined") return p;
    try {
      var r = p === "/hmr/events" ? new URL("/hmr/events", scriptSrc) : new URL(p, scriptSrc);
      return typeof window.location !== "undefined" && r.origin === window.location.origin ? p : r.toString();
    } catch (_e) { return p; }
  }
  var EVENTS_URL = resolveRoute("/hmr/events"), CLIENT_URL = resolveRoute("/hmr/client.js");
  var STATUS_CSS = ":host{all:initial;position:fixed;right:16px;bottom:16px;z-index:2147483646;pointer-events:none;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace}.pill{display:inline-flex;align-items:center;gap:8px;padding:7px 12px;border-radius:9999px;background:rgba(20,23,31,.92);border:1px solid #303646;box-shadow:0 8px 24px rgba(0,0,0,.35);color:#e5e7eb;font-size:12px;line-height:1.2}.dot{width:8px;height:8px;border-radius:50%;background:#f59e0b;flex-shrink:0}";
  var OVERLAY_CSS = ":host{all:initial;position:fixed;inset:0;z-index:2147483647;display:flex;align-items:flex-start;justify-content:center;padding:40px 20px;box-sizing:border-box;background:rgba(10,12,16,.78);backdrop-filter:blur(4px);font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;color:#f3f4f6;overflow:auto}.panel{width:100%;max-width:820px;background:#14171f;border:1px solid #303646;border-top:4px solid #ef4444;border-radius:10px;box-shadow:0 24px 64px rgba(0,0,0,.55);overflow:hidden}.header{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 18px;background:#1b1f2a;border-bottom:1px solid #2a3040}.title-group{display:flex;align-items:center;flex-wrap:wrap;gap:10px;min-width:0}.badge{display:inline-block;padding:3px 8px;border-radius:4px;background:rgba(239,68,68,.18);border:1px solid rgba(239,68,68,.45);color:#fca5a5;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}.title{margin:0;font-size:14px;font-weight:700;color:#fff}.dismiss{appearance:none;border:1px solid #3a4256;background:#232836;color:#e5e7eb;border-radius:6px;padding:6px 12px;font:inherit;font-size:12px;cursor:pointer;flex-shrink:0}.dismiss:hover{background:#2d3446;border-color:#525d78}.body{padding:18px;display:flex;flex-direction:column;gap:14px}.meta{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:12px;margin:0}.meta-label{color:#9ca3af;font-weight:600}.meta-value{color:#e5e7eb;word-break:break-all}.message{margin:0;padding:14px;border-radius:6px;background:#0d1017;border:1px solid #262c3a;color:#fecaca;font-size:13px;line-height:1.55;white-space:pre-wrap;word-break:break-word;overflow-x:auto}.footer{padding:10px 18px;background:#10131a;border-top:1px solid #232938;font-size:11px;color:#9ca3af}";
  function el(t, c, txt) { var n = document.createElement(t); if (c) n.className = c; if (txt !== undefined) n.textContent = txt; return n; }
  function addMeta(m, k, v) { if (v) { m.appendChild(el("span", "meta-label", k)); m.appendChild(el("span", "meta-value", v)); } }
  function clearNode(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  if (typeof customElements !== "undefined" && !customElements.get(OVERLAY_TAG)) {
    class CordisErrorOverlay extends HTMLElement {
      constructor() { super(); this._shadow = this.attachShadow({ mode: "open" }); this._onKeyDown = function (ev) { if (ev && ev.key === "Escape") this.remove(); }.bind(this); }
      connectedCallback() { window.addEventListener("keydown", this._onKeyDown); }
      disconnectedCallback() { window.removeEventListener("keydown", this._onKeyDown); }
      setError(err) {
        var r = this._shadow; clearNode(r); r.appendChild(el("style", "", OVERLAY_CSS));
        var p = el("div", "panel"), h = el("div", "header"), tg = el("div", "title-group");
        p.setAttribute("role", "alertdialog"); p.setAttribute("aria-modal", "true"); p.setAttribute("aria-label", "Cordis HMR Error");
        var phase = err && typeof err.phase === "string" && err.phase ? err.phase : "error";
        var name = err && typeof err.plugin_name === "string" && err.plugin_name ? err.plugin_name : "unknown plugin";
        tg.appendChild(el("span", "badge", phase)); tg.appendChild(el("h2", "title", "HMR Reload Failed: " + name));
        var btn = el("button", "dismiss", "Dismiss (Esc)"); btn.type = "button";
        var self = this; btn.addEventListener("click", function () { self.remove(); });
        h.appendChild(tg); h.appendChild(btn); p.appendChild(h);
        var b = el("div", "body"), m = el("div", "meta");
        addMeta(m, "Phase", phase); addMeta(m, "Plugin", name);
        if (err && typeof err.path === "string" && err.path) addMeta(m, "Path", err.path);
        if (err && Array.isArray(err.fiber_ids) && err.fiber_ids.length) addMeta(m, "Fibers", err.fiber_ids.map(String).join(", "));
        b.appendChild(m); b.appendChild(el("pre", "message", err && typeof err.message === "string" && err.message ? err.message : "Hot reload failed."));
        p.appendChild(b); p.appendChild(el("div", "footer", "Save a fix to clear this overlay automatically, or press Esc to dismiss."));
        r.appendChild(p);
      }
    }
    customElements.define(OVERLAY_TAG, CordisErrorOverlay);
  }
  if (typeof customElements !== "undefined" && !customElements.get(STATUS_TAG)) {
    class CordisHmrStatus extends HTMLElement {
      constructor() { super(); this._shadow = this.attachShadow({ mode: "open" }); }
      setStatus(txt) {
        var r = this._shadow; clearNode(r); r.appendChild(el("style", "", STATUS_CSS));
        var p = el("div", "pill"); p.setAttribute("role", "status"); p.setAttribute("aria-live", "polite");
        p.appendChild(el("span", "dot")); p.appendChild(el("span", "", txt)); r.appendChild(p);
      }
    }
    customElements.define(STATUS_TAG, CordisHmrStatus);
  }
  function mountSingleton(tag, fn, arg) {
    var ex = document.querySelector(tag), n = ex || document.createElement(tag);
    if (typeof n[fn] === "function") n[fn](arg);
    if (!ex) { var t = document.body || document.documentElement; if (t) t.appendChild(n); }
  }
  function removeSingleton(tag) { var ex = document.querySelector(tag); if (ex) ex.remove(); }
  function showOverlay(err) { mountSingleton(OVERLAY_TAG, "setError", err); }
  function clearOverlay() { removeSingleton(OVERLAY_TAG); }
  function parsePayload(raw) { try { return JSON.parse(raw); } catch (_e) { return null; } }
  function baseHref() { return window.location && typeof window.location.href === "string" ? window.location.href : "http://localhost/"; }
  function normCssPath(raw) {
    if (typeof raw !== "string") return "";
    var s = raw.trim().split("\\").join("/"); if (!s) return "";
    if (typeof URL !== "undefined") { try { return new URL(s, baseHref()).pathname; } catch (_e) {} }
    var h = s.indexOf("#"); if (h !== -1) s = s.slice(0, h);
    var q = s.indexOf("?"); if (q !== -1) s = s.slice(0, q);
    return s.charAt(0) === "/" ? s : "/" + s;
  }
  function bustHref(raw, ts) {
    var st = String(ts);
    if (typeof URL !== "undefined") { try { var u = new URL(raw, baseHref()); u.searchParams.set("t", st); return u.href; } catch (_e) {} }
    var h = raw.indexOf("#"), hash = h !== -1 ? raw.slice(h) : "", base = h !== -1 ? raw.slice(0, h) : raw;
    return base + (base.indexOf("?") === -1 ? "?" : "&") + "t=" + encodeURIComponent(st) + hash;
  }
  function hotSwapStylesheet(href, ts) {
    var target = normCssPath(href);
    if (!target || typeof document.querySelectorAll !== "function") return 0;
    var links = document.querySelectorAll('link[rel="stylesheet"]'), matched = 0;
    for (var i = 0; i < links.length; i += 1) {
      var l = links[i]; if (l.dataset && l.dataset.cordisHmrPending === "1") continue;
      var raw = typeof l.getAttribute === "function" ? l.getAttribute("href") : l.href;
      if (!raw || normCssPath(raw) !== target || !l.parentNode) continue;
      var next = l.cloneNode(false); if (next.dataset) next.dataset.cordisHmrPending = "1";
      next.href = bustHref(raw, ts);
      (function (o, n) {
        var done = false;
        n.onload = function () { if (done) return; done = true; if (n.dataset) delete n.dataset.cordisHmrPending; if (o.parentNode) o.parentNode.removeChild(o); };
        n.onerror = function () { if (done) return; done = true; if (n.parentNode) n.parentNode.removeChild(n); };
      })(l, next);
      l.parentNode.insertBefore(next, l.nextSibling); matched += 1;
    }
    return matched;
  }
  if (typeof EventSource === "undefined") return;
  var RECONNECT_INITIAL_MS = 250, RECONNECT_MAX_MS = 5000, SKIP_REASON_DIGEST_UNCHANGED = "artifact digest unchanged";
  var activeErrors = new Map(), currentSource = null, reconnectTimer = null, reconnectDelayMs = RECONNECT_INITIAL_MS, reconnecting = false, knownServerEpoch = null;
  var lastEventId = null;
  function recordLastEventId(ev) { if (ev && typeof ev.lastEventId === "string" && ev.lastEventId) lastEventId = ev.lastEventId; }
  function buildEventsUrl(cursor) { return !cursor ? EVENTS_URL : EVENTS_URL + (EVENTS_URL.indexOf("?") === -1 ? "?" : "&") + "last_event_id=" + encodeURIComponent(cursor); }
  function errorKey(p, e) { return (typeof p === "string" && p) || (e && typeof e.path === "string" && e.path) || (e && typeof e.plugin_name === "string" && e.plugin_name) || "__unknown__"; }
  function refreshAndReconnect() {
    if (typeof fetch !== "function") { reconnecting = false; connect(); return; }
    fetch(CLIENT_URL, { method: "HEAD", credentials: "include", cache: "no-store" })
      .then(function (r) { reconnecting = false; if (r && (r.ok || r.status === 204)) connect(); else scheduleReconnect(); })
      .catch(function () { reconnecting = false; scheduleReconnect(); });
  }
  function scheduleReconnect() {
    if (reconnecting) return; reconnecting = true;
    if (currentSource) { currentSource.close(); currentSource = null; }
    mountSingleton(STATUS_TAG, "setStatus", "HMR reconnecting...");
    var d = reconnectDelayMs; reconnectDelayMs = Math.min(reconnectDelayMs * 2, RECONNECT_MAX_MS);
    if (reconnectTimer !== null) clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(function () { reconnectTimer = null; refreshAndReconnect(); }, d);
  }
  function connect() {
    if (currentSource) currentSource.close();
    var sentCursor = Boolean(lastEventId);
    var source = new EventSource(buildEventsUrl(lastEventId), { withCredentials: true });
    currentSource = source;
    source.onerror = function () { if (currentSource === source) scheduleReconnect(); };
    source.addEventListener("connected", function (ev) {
      recordLastEventId(ev); reconnectDelayMs = RECONNECT_INITIAL_MS; removeSingleton(STATUS_TAG);
      var payload = parsePayload(ev.data); if (!payload) return;
      var ep = payload.event && typeof payload.event.server_epoch === "string" && payload.event.server_epoch ? payload.event.server_epoch : null;
      if (knownServerEpoch !== null && ep !== null && ep !== knownServerEpoch) { dispatch("connected", payload.event, payload); window.location.reload(); return; }
      if (ep !== null) knownServerEpoch = ep;
      if (!sentCursor) { activeErrors.clear(); clearOverlay(); }
      dispatch("connected", payload.event, payload);
    });
    source.addEventListener("failed", function (ev) {
      recordLastEventId(ev); var payload = parsePayload(ev.data); if (!payload || !payload.event) return;
      var err = payload.event.error || payload.event;
      if (err && !err.path && typeof payload.event.path === "string") err = { phase: err.phase, plugin_name: err.plugin_name, path: payload.event.path, message: err.message, fiber_ids: err.fiber_ids };
      activeErrors.set(errorKey(payload.event.path, err), err); showOverlay(err); dispatch("failed", payload.event, payload);
    });
    source.addEventListener("reloaded", function (ev) {
      recordLastEventId(ev); var payload = parsePayload(ev.data); if (!payload) return;
      if (payload.event && typeof payload.event.path === "string" && payload.event.path) activeErrors.delete(payload.event.path);
      if (activeErrors.size === 0) clearOverlay(); else showOverlay(activeErrors.values().next().value);
      dispatch("reloaded", payload.event, payload);
    });
    source.addEventListener("skipped", function (ev) {
      recordLastEventId(ev); var payload = parsePayload(ev.data); if (!payload) return;
      if (payload.event && payload.event.reason === SKIP_REASON_DIGEST_UNCHANGED && typeof payload.event.path === "string" && payload.event.path) {
        activeErrors.delete(payload.event.path);
        if (activeErrors.size === 0) clearOverlay(); else showOverlay(activeErrors.values().next().value);
      }
      dispatch("skipped", payload.event, payload);
    });
    source.addEventListener("full-reload", function (ev) {
      recordLastEventId(ev); var payload = parsePayload(ev.data);
      if (payload) dispatch("full-reload", payload.event, payload);
      window.location.reload();
    });
    source.addEventListener("custom", function (ev) {
      recordLastEventId(ev); var payload = parsePayload(ev.data);
      if (!payload || !payload.event || typeof payload.event.event !== "string" || !payload.event.event) return;
      var n = payload.event.event, d = { event: n, payload: typeof payload.event.payload === "string" ? payload.event.payload : "" };
      dispatch(n, d, payload); if (n !== "custom") dispatch("custom", d, payload);
    });
    source.addEventListener("css-update", function (ev) {
      recordLastEventId(ev); var payload = parsePayload(ev.data); if (!payload || !payload.event) return;
      var evData = payload.event;
      var href = (typeof evData.href === "string" && evData.href) || (typeof evData.path === "string" ? evData.path : "");
      var ts = typeof evData.timestamp_ms === "number" ? evData.timestamp_ms : typeof payload.timestamp_ms === "number" ? payload.timestamp_ms : Date.now();
      if (href) hotSwapStylesheet(href, ts); dispatch("css-update", evData, payload);
    });
  }
  connect();
})();
"##;
