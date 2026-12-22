mod client_js;
mod guard;

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_core::integrity::blake3_hash;
use futures_util::stream;
use ntex::http::StatusCode;
use ntex::util::Bytes;
use ntex::web;
use tokio::sync::broadcast;

use crate::protocol::{
    HmrErrorEnvelope, HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, POSTCARD_CONTENT_TYPE,
    ReloadEvent, SSE_CONTENT_TYPE, decode_postcard, encode_postcard, encode_postcard_frame,
};
use crate::watcher::{SharedHmrEvent, WasmHmr};

pub use client_js::JS_CONTENT_TYPE;

#[doc(hidden)]
pub use client_js::HMR_CLIENT_JS;
#[doc(hidden)]
pub use guard::{
    HmrCookieError, MAX_COOKIE_HEADER_BYTES, MAX_COOKIE_PAIRS, format_hmr_session_cookie,
    generate_ephemeral_token, is_allowed_sec_fetch_site, is_loopback_authority,
    is_valid_loopback_origin, is_valid_loopback_referer, scan_cookie_header_for_name,
};
use guard::{
    has_valid_bearer_token, has_valid_loopback_host, has_valid_origin,
    has_valid_postcard_content_type, has_valid_read_sec_fetch_site, has_valid_referer,
    has_valid_sec_fetch_site, has_valid_session_cookie, validated_loopback_origin,
};

/// Route path for triggering manual or supervisor-driven `.wasm` hot reloads.
pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";

/// Route path for querying HMR status and reload counters.
pub const HMR_STATUS_ROUTE: &str = "/hmr/status";

/// Route path for streaming live HMR events (`text/event-stream` SSE or length-prefixed `application/x-postcard`).
pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";

/// Route path for serving the self-contained browser HMR client and Shadow DOM error overlay.
pub const HMR_CLIENT_ROUTE: &str = "/hmr/client.js";

/// Cookie name used for the `HttpOnly`, `SameSite=Strict`, `Path=/hmr/events` browser SSE session cookie.
pub const HMR_SESSION_COOKIE_NAME: &str = "cordis_hmr_session";

const MAX_ACCEPT_HEADER_BYTES: usize = 512;
const MAX_LAST_EVENT_ID_BYTES: usize = 128;
const MAX_QUERY_STRING_BYTES: usize = 2048;
const MAX_QUERY_PAIRS: usize = 64;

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

/// Optional loopback-only `ntex` control and event-stream endpoint for [`WasmHmr`].
///
/// Every request is guarded before route dispatch:
/// - `Host` must be a loopback authority (`127.0.0.1`, `localhost`, or `[::1]`, with optional port).
/// - `Sec-Fetch-Site` (when present) must be `same-origin` or `none`, except `GET /hmr/client.js`
///   and `GET /hmr/events` which also permit `same-site` when `Origin` or `Referer` confirms a
///   validated loopback origin.
/// - `Origin` and `Referer` (when present) must be `http`/`https` loopback origins.
/// - `GET /hmr/client.js` serves the browser HMR client and issues a `SameSite=Strict`,
///   `HttpOnly`, `Path=/hmr/events` session cookie containing the ephemeral HMR token.
/// - `GET /hmr/events` with `Accept: text/event-stream` accepts either `Authorization: Bearer`
///   or the `SameSite=Strict` session cookie (verified in constant time via BLAKE3), and echoes
///   `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials: true`, and `Vary: Origin`
///   when a validated loopback `Origin` header is present.
/// - `POST /hmr/reload`, `GET /hmr/status`, and non-SSE `GET /hmr/events` strictly require
///   `Authorization: Bearer <token>` (cookie-only requests are rejected with HTTP 401).
/// - `POST /hmr/reload` unconditionally requires `Content-Type: application/x-postcard`.
///
/// Wire formats:
/// - `POST /hmr/reload` & `GET /hmr/status`: `application/x-postcard` binary framing (zero JSON).
/// - `GET /hmr/client.js`: `application/javascript; charset=utf-8` with `Cache-Control: no-store`.
/// - `GET /hmr/events`: negotiates `text/event-stream` (SSE with JSON payload) when `Accept`
///   contains `text/event-stream`, or length-prefixed `application/x-postcard` binary frames otherwise.
#[derive(Clone)]
pub struct HmrHttpControl {
    hmr: WasmHmr,
    auth_token: Arc<str>,
    auth_token_digest: [u8; 32],
}

impl HmrHttpControl {
    /// Creates a new [`HmrHttpControl`] backed by `hmr` with a fresh cryptographically random
    /// 32-byte ephemeral bearer token (64 lowercase hexadecimal characters).
    pub fn new(hmr: WasmHmr) -> Self {
        let token = generate_ephemeral_token();
        Self::with_token(hmr, token)
    }

    /// Creates a new [`HmrHttpControl`] backed by `hmr` using an explicit bearer `token`.
    ///
    /// Intended for supervisors and integration tests that configure deterministic credentials.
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

    /// Handles a single `ntex` HTTP request for `/hmr/client.js`, `/hmr/reload`, `/hmr/status`,
    /// or `/hmr/events`.
    pub async fn handle_ntex_request(
        &self,
        req: &web::HttpRequest,
        body: Bytes,
    ) -> web::HttpResponse {
        if let Err(rejected) = validate_loopback_guard(req) {
            return rejected;
        }

        match (req.method().as_str(), req.path()) {
            ("GET", HMR_CLIENT_ROUTE) => self.handle_client_js(),
            ("HEAD", HMR_CLIENT_ROUTE) => self.handle_client_js_head(req),
            ("GET", HMR_EVENTS_ROUTE) => {
                let format = negotiate_wire_format(req);
                let authorized = match format {
                    EventWireFormat::Sse => {
                        self.has_valid_bearer(req) || self.has_valid_cookie(req)
                    }
                    EventWireFormat::Postcard => self.has_valid_bearer(req),
                };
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
                self.handle_status()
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

    fn has_valid_bearer(&self, req: &web::HttpRequest) -> bool {
        has_valid_bearer_token(req, &self.auth_token, &self.auth_token_digest)
    }

    fn has_valid_cookie(&self, req: &web::HttpRequest) -> bool {
        has_valid_session_cookie(req, &self.auth_token, &self.auth_token_digest)
    }

    fn handle_client_js(&self) -> web::HttpResponse {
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

        web::HttpResponse::Ok()
            .set_header("content-type", JS_CONTENT_TYPE)
            .set_header("cache-control", "no-store")
            .set_header("set-cookie", set_cookie)
            .body(HMR_CLIENT_JS)
    }

    fn handle_client_js_head(&self, req: &web::HttpRequest) -> web::HttpResponse {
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

        let mut resp = web::HttpResponse::NoContent();
        resp.set_header("cache-control", "no-store")
            .set_header("set-cookie", set_cookie);
        if let Some(origin) = validated_loopback_origin(req) {
            resp.set_header("access-control-allow-origin", origin)
                .set_header("access-control-allow-credentials", "true")
                .set_header("vary", "Origin");
        }
        resp.build()
    }

    async fn handle_reload(&self, req: &web::HttpRequest, body: Bytes) -> web::HttpResponse {
        if !has_valid_postcard_content_type(req) {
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

    fn handle_status(&self) -> web::HttpResponse {
        let status = self.hmr.status();
        postcard_response(StatusCode::OK, &status)
    }

    fn handle_events(&self, req: &web::HttpRequest, format: EventWireFormat) -> web::HttpResponse {
        let parsed_last_id = parse_last_event_id(req);
        let last_event_epoch = parsed_last_id.as_ref().and_then(|p| p.epoch.as_deref());
        let last_event_seq = parsed_last_id.as_ref().map(|p| p.seq);
        let server_epoch: Arc<str> = Arc::from(self.hmr.server_epoch());

        let sub = self
            .hmr
            .subscribe_shared_with_replay(last_event_epoch, last_event_seq);
        let missed = sub.missed;
        let needs_full_reload = sub.needs_full_reload;
        let latest_seq = sub.latest_seq;
        let active_errors = sub.active_errors;
        let rx = sub.rx;

        enum InitialEvent {
            Owned(HmrEventEnvelope),
            Shared(Arc<SharedHmrEvent>),
        }

        let mut initial = VecDeque::with_capacity(missed.len() + active_errors.len() + 2);
        initial.push_back(InitialEvent::Owned(HmrEventEnvelope {
            seq: latest_seq,
            timestamp_ms: now_epoch_ms(),
            event: ReloadEvent::Connected {
                latest_seq,
                server_epoch: server_epoch.to_string(),
            },
        }));
        if needs_full_reload {
            let reason = if let Some(epoch) = last_event_epoch
                && epoch != server_epoch.as_ref()
            {
                format!(
                    "server epoch changed (client={epoch}, current={})",
                    server_epoch.as_ref()
                )
            } else {
                format!(
                    "requested Last-Event-ID {} is out of range or was evicted from the bounded replay buffer (latest_seq={latest_seq})",
                    last_event_seq.unwrap_or(0)
                )
            };
            initial.push_back(InitialEvent::Owned(HmrEventEnvelope {
                seq: latest_seq,
                timestamp_ms: now_epoch_ms(),
                event: ReloadEvent::FullReload { reason },
            }));
        } else if last_event_seq.is_none() {
            for (path, error) in active_errors {
                initial.push_back(InitialEvent::Owned(HmrEventEnvelope {
                    seq: latest_seq,
                    timestamp_ms: now_epoch_ms(),
                    event: ReloadEvent::Failed { path, error },
                }));
            }
        } else {
            for shared in missed {
                initial.push_back(InitialEvent::Shared(shared));
            }
        }

        struct StreamState {
            format: EventWireFormat,
            server_epoch: Arc<str>,
            initial: VecDeque<InitialEvent>,
            rx: broadcast::Receiver<Arc<SharedHmrEvent>>,
            last_seq: u64,
        }

        let state = StreamState {
            format,
            server_epoch,
            initial,
            rx,
            last_seq: latest_seq,
        };

        let body_stream = stream::unfold(state, |mut st| async move {
            if let Some(item) = st.initial.pop_front() {
                let bytes = match item {
                    InitialEvent::Owned(env) => {
                        encode_event_chunk_with_epoch(st.format, &st.server_epoch, &env)
                    }
                    InitialEvent::Shared(shared) => encode_shared_event_chunk(st.format, &shared),
                };
                return Some((Ok::<Bytes, std::io::Error>(bytes), st));
            }
            match st.rx.recv().await {
                Ok(shared) => {
                    st.last_seq = shared.envelope().seq;
                    let bytes = encode_shared_event_chunk(st.format, &shared);
                    Some((Ok::<Bytes, std::io::Error>(bytes), st))
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    let env = HmrEventEnvelope {
                        seq: st.last_seq,
                        timestamp_ms: now_epoch_ms(),
                        event: ReloadEvent::FullReload {
                            reason: format!("event stream lagged behind by {skipped} message(s)"),
                        },
                    };
                    let bytes = encode_event_chunk_with_epoch(st.format, &st.server_epoch, &env);
                    Some((Ok::<Bytes, std::io::Error>(bytes), st))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        });

        let content_type = match format {
            EventWireFormat::Sse => SSE_CONTENT_TYPE,
            EventWireFormat::Postcard => POSTCARD_CONTENT_TYPE,
        };

        let mut resp = web::HttpResponse::Ok();
        resp.set_header("content-type", content_type)
            .set_header("cache-control", "no-cache");
        if let Some(origin) = validated_loopback_origin(req) {
            resp.set_header("access-control-allow-origin", origin)
                .set_header("access-control-allow-credentials", "true")
                .set_header("vary", "Origin");
        }
        resp.streaming(Box::pin(body_stream))
    }

    /// Mounts `/hmr/client.js` (`GET`, `HEAD`), `/hmr/reload` (`POST`), `/hmr/status` (`GET`),
    /// and `/hmr/events` (`GET`) onto an `ntex` [`web::ServiceConfig`].
    pub fn configure_ntex(self, cfg: &mut web::ServiceConfig) {
        let client_ctrl = self.clone();
        cfg.route(
            HMR_CLIENT_ROUTE,
            web::get().to(move |req: web::HttpRequest| {
                let ctrl = client_ctrl.clone();
                async move { ctrl.handle_ntex_request(&req, Bytes::new()).await }
            }),
        );
        let client_head_ctrl = self.clone();
        cfg.route(
            HMR_CLIENT_ROUTE,
            web::head().to(move |req: web::HttpRequest| {
                let ctrl = client_head_ctrl.clone();
                async move { ctrl.handle_ntex_request(&req, Bytes::new()).await }
            }),
        );
        let reload_ctrl = self.clone();
        cfg.route(
            HMR_RELOAD_ROUTE,
            web::post().to(move |req: web::HttpRequest, body: Bytes| {
                let ctrl = reload_ctrl.clone();
                async move { ctrl.handle_ntex_request(&req, body).await }
            }),
        );
        let status_ctrl = self.clone();
        cfg.route(
            HMR_STATUS_ROUTE,
            web::get().to(move |req: web::HttpRequest| {
                let ctrl = status_ctrl.clone();
                async move { ctrl.handle_ntex_request(&req, Bytes::new()).await }
            }),
        );
        let events_ctrl = self;
        cfg.route(
            HMR_EVENTS_ROUTE,
            web::get().to(move |req: web::HttpRequest| {
                let ctrl = events_ctrl.clone();
                async move { ctrl.handle_ntex_request(&req, Bytes::new()).await }
            }),
        );
    }

    /// Binds an `ntex` HTTP server strictly on loopback (`127.0.0.1:<port>`) so external hosts
    /// cannot trigger plugin reloads or subscribe to HMR events.
    pub fn bind_loopback(self, port: u16) -> std::io::Result<ntex::server::Server> {
        let addr = loopback_bind_addr(port);
        let server = web::HttpServer::new(async move |_| {
            let ctrl = self.clone();
            web::App::new().configure(move |cfg| ctrl.configure_ntex(cfg))
        })
        .bind(addr, ntex::SharedCfg::new("cordis-hmr"))?
        .run();
        Ok(server)
    }
}

fn validate_loopback_guard(req: &web::HttpRequest) -> Result<(), web::HttpResponse> {
    if !has_valid_loopback_host(req) {
        return Err(postcard_response(
            StatusCode::FORBIDDEN,
            &HmrErrorEnvelope::new(
                "forbidden_host",
                "HMR control endpoint requires a loopback Host header (127.0.0.1, localhost, or [::1])",
            ),
        ));
    }

    let allow_loopback_same_site = matches!(
        (req.method().as_str(), req.path()),
        ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE)
    );
    let valid_fetch_site = if allow_loopback_same_site {
        has_valid_read_sec_fetch_site(req)
    } else {
        has_valid_sec_fetch_site(req)
    };

    if !valid_fetch_site || !has_valid_origin(req) || !has_valid_referer(req) {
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

fn unauthorized_response() -> web::HttpResponse {
    postcard_response(
        StatusCode::UNAUTHORIZED,
        &HmrErrorEnvelope::new("unauthorized", "missing or invalid bearer token"),
    )
}

fn negotiate_wire_format(req: &web::HttpRequest) -> EventWireFormat {
    let Some(header) = req.headers().get("accept") else {
        return EventWireFormat::Postcard;
    };
    if header.as_bytes().len() > MAX_ACCEPT_HEADER_BYTES {
        return EventWireFormat::Postcard;
    }
    let Ok(accept) = header.to_str() else {
        return EventWireFormat::Postcard;
    };
    if accept
        .split(',')
        .map(|part| part.split(';').next().unwrap_or("").trim())
        .any(|media| media.eq_ignore_ascii_case(SSE_CONTENT_TYPE))
    {
        EventWireFormat::Sse
    } else {
        EventWireFormat::Postcard
    }
}

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLastEventId {
    pub epoch: Option<String>,
    pub seq: u64,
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
        let seq = seq_str.parse::<u64>().ok()?;
        Some(ParsedLastEventId {
            epoch: Some(epoch.to_owned()),
            seq,
        })
    } else {
        let seq = trimmed.parse::<u64>().ok()?;
        Some(ParsedLastEventId { epoch: None, seq })
    }
}

#[doc(hidden)]
pub fn parse_last_event_id_query(query: &str) -> Option<ParsedLastEventId> {
    if query.is_empty() || query.len() > MAX_QUERY_STRING_BYTES {
        return None;
    }
    let mut pair_count = 0usize;
    for segment in query.split('&') {
        pair_count = pair_count.saturating_add(1);
        if pair_count > MAX_QUERY_PAIRS {
            return None;
        }
        let Some((key, raw_val)) = segment.split_once('=') else {
            continue;
        };
        if key == "last_event_id" {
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
    let mut i = 0usize;
    while i < bytes.len() {
        let decoded_byte = if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            i += 3;
            (hi << 4) | lo
        } else {
            let b = bytes[i];
            i += 1;
            b
        };
        if out.len() >= max_bytes {
            return None;
        }
        out.push(decoded_byte);
    }
    String::from_utf8(out).ok()
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_last_event_id(req: &web::HttpRequest) -> Option<ParsedLastEventId> {
    if let Some(header_val) = req.headers().get("last-event-id") {
        let raw = header_val.to_str().ok()?;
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
            let epoch = shared.server_epoch();
            shared.sse_frame(|env| encode_sse_chunk_with_epoch(env, epoch))
        }
        EventWireFormat::Postcard => shared.postcard_frame(encode_postcard_chunk),
    }
}

#[doc(hidden)]
pub fn encode_event_chunk(format: EventWireFormat, env: &HmrEventEnvelope) -> Bytes {
    match format {
        EventWireFormat::Sse => encode_sse_chunk_with_epoch(env, None),
        EventWireFormat::Postcard => encode_postcard_chunk(env),
    }
}

fn encode_event_chunk_with_epoch(
    format: EventWireFormat,
    server_epoch: &str,
    env: &HmrEventEnvelope,
) -> Bytes {
    match format {
        EventWireFormat::Sse => encode_sse_chunk_with_epoch(env, Some(server_epoch)),
        EventWireFormat::Postcard => encode_postcard_chunk(env),
    }
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseFormatError {
    InvalidEventName,
    InvalidEventId,
}

/// Formats a single Server-Sent Event frame in a single pass with zero regular expressions.
///
/// Rejects `\r` and `\n` in `event`, rejects `\r`, `\n`, and `\0` in `id`, splits `data`
/// on `\r\n`, `\r`, and `\n` into `data:` lines, and terminates the frame with a blank line.
#[doc(hidden)]
pub fn format_sse_event(id: &str, event: &str, data: &str) -> Result<Vec<u8>, SseFormatError> {
    let id_bytes = id.as_bytes();
    if id_bytes.iter().any(|&b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(SseFormatError::InvalidEventId);
    }
    let event_bytes = event.as_bytes();
    if event_bytes.iter().any(|&b| matches!(b, b'\r' | b'\n')) {
        return Err(SseFormatError::InvalidEventName);
    }

    let data_bytes = data.as_bytes();
    let mut out = Vec::with_capacity(id_bytes.len() + event_bytes.len() + data_bytes.len() + 32);
    out.extend_from_slice(b"id: ");
    out.extend_from_slice(id_bytes);
    out.push(b'\n');

    out.extend_from_slice(b"event: ");
    out.extend_from_slice(event_bytes);
    out.push(b'\n');

    let mut i = 0usize;
    let mut line_start = 0usize;
    while i < data_bytes.len() {
        let b = data_bytes[i];
        if b == b'\r' || b == b'\n' {
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(&data_bytes[line_start..i]);
            out.push(b'\n');
            if b == b'\r' && data_bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
            line_start = i;
        } else {
            i += 1;
        }
    }
    out.extend_from_slice(b"data: ");
    out.extend_from_slice(&data_bytes[line_start..]);
    out.push(b'\n');
    out.push(b'\n');
    Ok(out)
}

fn encode_sse_chunk_with_epoch(env: &HmrEventEnvelope, server_epoch: Option<&str>) -> Bytes {
    let json = format_envelope_json(env);
    let id = match server_epoch {
        Some(epoch) if !epoch.is_empty() => format!("{epoch}:{}", env.seq),
        _ => env.seq.to_string(),
    };
    let event_type = env.event.event_type();
    let frame = format_sse_event(&id, event_type, &json).unwrap_or_default();
    Bytes::from(frame)
}

fn encode_postcard_chunk(env: &HmrEventEnvelope) -> Bytes {
    Bytes::from(encode_postcard_frame(env).unwrap_or_default())
}

#[doc(hidden)]
pub fn format_envelope_json(env: &HmrEventEnvelope) -> String {
    let mut out = String::with_capacity(192);
    let _ = write!(
        out,
        "{{\"seq\":{},\"timestamp_ms\":{},\"type\":\"{}\",\"event\":",
        env.seq,
        env.timestamp_ms,
        env.event.event_type()
    );
    match &env.event {
        ReloadEvent::Connected {
            latest_seq,
            server_epoch,
        } => {
            let _ = write!(out, "{{\"latest_seq\":{latest_seq},\"server_epoch\":");
            push_json_string(&mut out, server_epoch);
            out.push('}');
        }
        ReloadEvent::FullReload { reason } => {
            out.push_str("{\"reason\":");
            push_json_string(&mut out, reason);
            out.push('}');
        }
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            out.push_str("{\"path\":");
            push_json_string(&mut out, path);
            out.push_str(",\"plugin_name\":");
            push_json_string(&mut out, plugin_name);
            let _ = write!(out, ",\"replaced_fibers\":{replaced_fibers}}}");
        }
        ReloadEvent::Failed { path, error } => {
            out.push_str("{\"path\":");
            push_json_string(&mut out, path);
            out.push_str(",\"error\":{\"phase\":");
            push_json_string(&mut out, error.phase.as_str());
            out.push_str(",\"plugin_name\":");
            push_json_string(&mut out, &error.plugin_name);
            out.push_str(",\"path\":");
            push_json_string(&mut out, &error.path);
            out.push_str(",\"message\":");
            push_json_string(&mut out, &error.message);
            out.push_str(",\"fiber_ids\":[");
            for (i, id) in error.fiber_ids.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{id}");
            }
            out.push_str("]}}");
        }
        ReloadEvent::Skipped { path, reason } => {
            out.push_str("{\"path\":");
            push_json_string(&mut out, path);
            out.push_str(",\"reason\":");
            push_json_string(&mut out, reason);
            out.push('}');
        }
        ReloadEvent::Custom { event, payload } => {
            out.reserve(event.len().saturating_add(payload.len()).saturating_add(32));
            out.push_str("{\"event\":");
            push_json_string(&mut out, event);
            out.push_str(",\"payload\":");
            push_json_string(&mut out, payload);
            out.push('}');
        }
        ReloadEvent::CssUpdated {
            path,
            href,
            timestamp_ms,
        } => {
            out.push_str("{\"path\":");
            push_json_string(&mut out, path);
            out.push_str(",\"href\":");
            push_json_string(&mut out, href);
            let _ = write!(out, ",\"timestamp_ms\":{timestamp_ms}}}");
        }
    }
    out.push('}');
    out
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn postcard_response<T: serde::Serialize>(status: StatusCode, payload: &T) -> web::HttpResponse {
    let bytes = encode_postcard(payload).unwrap_or_default();
    web::HttpResponse::builder(status)
        .set_header("content-type", POSTCARD_CONTENT_TYPE)
        .body(bytes)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
