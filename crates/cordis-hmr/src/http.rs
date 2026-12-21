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

use client_js::HMR_CLIENT_JS;
use guard::{
    format_hmr_session_cookie, generate_ephemeral_token, has_valid_bearer_token,
    has_valid_loopback_host, has_valid_origin, has_valid_postcard_content_type,
    has_valid_read_sec_fetch_site, has_valid_referer, has_valid_sec_fetch_site,
    has_valid_session_cookie, validated_loopback_origin,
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

/// Returns a loopback-only (`127.0.0.1`) [`SocketAddr`] for binding the HMR control server.
pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventWireFormat {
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
        let last_event_id = parse_last_event_id(req);

        let (missed, needs_full_reload, latest_seq, rx) =
            self.hmr.subscribe_shared_with_replay(last_event_id);

        enum InitialEvent {
            Owned(HmrEventEnvelope),
            Shared(Arc<SharedHmrEvent>),
        }

        let mut initial = VecDeque::with_capacity(missed.len() + 2);
        initial.push_back(InitialEvent::Owned(HmrEventEnvelope {
            seq: latest_seq,
            timestamp_ms: now_epoch_ms(),
            event: ReloadEvent::Connected { latest_seq },
        }));
        if needs_full_reload {
            initial.push_back(InitialEvent::Owned(HmrEventEnvelope {
                seq: latest_seq,
                timestamp_ms: now_epoch_ms(),
                event: ReloadEvent::FullReload {
                    reason: format!(
                        "requested Last-Event-ID {} was evicted from the bounded replay buffer (latest_seq={latest_seq})",
                        last_event_id.unwrap_or(0)
                    ),
                },
            }));
        } else {
            for shared in missed {
                initial.push_back(InitialEvent::Shared(shared));
            }
        }

        struct StreamState {
            format: EventWireFormat,
            initial: VecDeque<InitialEvent>,
            rx: broadcast::Receiver<Arc<SharedHmrEvent>>,
            last_seq: u64,
        }

        let state = StreamState {
            format,
            initial,
            rx,
            last_seq: latest_seq,
        };

        let body_stream = stream::unfold(state, |mut st| async move {
            if let Some(item) = st.initial.pop_front() {
                let bytes = match item {
                    InitialEvent::Owned(env) => encode_event_chunk(st.format, &env),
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
                    let bytes = encode_event_chunk(st.format, &env);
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

    /// Mounts `/hmr/client.js` (`GET`), `/hmr/reload` (`POST`), `/hmr/status` (`GET`),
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

    let allow_loopback_same_site =
        req.method() == "GET" && matches!(req.path(), HMR_CLIENT_ROUTE | HMR_EVENTS_ROUTE);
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

fn parse_last_event_id(req: &web::HttpRequest) -> Option<u64> {
    req.headers()
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|s| s.parse::<u64>().ok())
}

fn encode_shared_event_chunk(format: EventWireFormat, shared: &SharedHmrEvent) -> Bytes {
    match format {
        EventWireFormat::Sse => shared.sse_frame(encode_sse_chunk),
        EventWireFormat::Postcard => shared.postcard_frame(encode_postcard_chunk),
    }
}

fn encode_event_chunk(format: EventWireFormat, env: &HmrEventEnvelope) -> Bytes {
    match format {
        EventWireFormat::Sse => encode_sse_chunk(env),
        EventWireFormat::Postcard => encode_postcard_chunk(env),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SseFormatError {
    InvalidEventName,
    InvalidEventId,
}

/// Formats a single Server-Sent Event frame in a single pass with zero regular expressions.
///
/// Rejects `\r` and `\n` in `event`, rejects `\r`, `\n`, and `\0` in `id`, splits `data`
/// on `\r\n`, `\r`, and `\n` into `data:` lines, and terminates the frame with a blank line.
fn format_sse_event(id: &str, event: &str, data: &str) -> Result<Vec<u8>, SseFormatError> {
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

fn encode_sse_chunk(env: &HmrEventEnvelope) -> Bytes {
    let json = format_envelope_json(env);
    let id = env.seq.to_string();
    let event_type = env.event.event_type();
    let frame = format_sse_event(&id, event_type, &json).unwrap_or_default();
    Bytes::from(frame)
}

fn encode_postcard_chunk(env: &HmrEventEnvelope) -> Bytes {
    Bytes::from(encode_postcard_frame(env).unwrap_or_default())
}

fn format_envelope_json(env: &HmrEventEnvelope) -> String {
    let mut out = String::with_capacity(192);
    let _ = write!(
        out,
        "{{\"seq\":{},\"timestamp_ms\":{},\"type\":\"{}\",\"event\":",
        env.seq,
        env.timestamp_ms,
        env.event.event_type()
    );
    match &env.event {
        ReloadEvent::Connected { latest_seq } => {
            let _ = write!(out, "{{\"latest_seq\":{latest_seq}}}");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_event_chunk_formats_sse_frames_with_local_formatter() {
        let env = HmrEventEnvelope {
            seq: 7,
            timestamp_ms: 1_700_000_000_000,
            event: ReloadEvent::Reloaded {
                path: "/plugins/demo.wasm".to_owned(),
                plugin_name: "demo".to_owned(),
                replaced_fibers: 2,
            },
        };
        let chunk = encode_event_chunk(EventWireFormat::Sse, &env);
        let text = std::str::from_utf8(&chunk).expect("valid utf8");
        let expected_json = format_envelope_json(&env);
        assert_eq!(
            text,
            format!("id: 7\nevent: reloaded\ndata: {expected_json}\n\n")
        );
    }

    #[test]
    fn format_sse_event_splits_multiline_data_and_rejects_control_bytes() {
        let multi = format_sse_event("42", "update", "line1\nline2\r\nline3\rline4")
            .expect("valid multiline event");
        assert_eq!(
            multi,
            b"id: 42\nevent: update\ndata: line1\ndata: line2\ndata: line3\ndata: line4\n\n"
        );

        assert_eq!(
            format_sse_event("1", "ping", "").expect("empty data"),
            b"id: 1\nevent: ping\ndata: \n\n"
        );
        assert_eq!(
            format_sse_event("1", "ping", "a\n").expect("trailing newline"),
            b"id: 1\nevent: ping\ndata: a\ndata: \n\n"
        );

        for bad_event in ["bad\rname", "bad\nname", "bad\r\nname", "\r", "\n"] {
            assert_eq!(
                format_sse_event("1", bad_event, "ok"),
                Err(SseFormatError::InvalidEventName)
            );
        }
        for bad_id in ["bad\rid", "bad\nid", "bad\0id", "a\r\nb", "\0"] {
            assert_eq!(
                format_sse_event(bad_id, "ok", "ok"),
                Err(SseFormatError::InvalidEventId)
            );
        }
    }

    #[test]
    fn encode_shared_event_chunk_populates_only_requested_format() {
        let shared = SharedHmrEvent::new(HmrEventEnvelope {
            seq: 9,
            timestamp_ms: 1_700_000_000_000,
            event: ReloadEvent::Reloaded {
                path: "/plugins/demo.wasm".to_owned(),
                plugin_name: "demo".to_owned(),
                replaced_fibers: 1,
            },
        });
        assert!(!shared.has_cached_sse());
        assert!(!shared.has_cached_postcard());

        let sse_a = encode_shared_event_chunk(EventWireFormat::Sse, &shared);
        let sse_b = encode_shared_event_chunk(EventWireFormat::Sse, &shared);
        assert_eq!(sse_a, sse_b);
        assert!(shared.has_cached_sse());
        assert!(!shared.has_cached_postcard());

        let bin_a = encode_shared_event_chunk(EventWireFormat::Postcard, &shared);
        let bin_b = encode_shared_event_chunk(EventWireFormat::Postcard, &shared);
        assert_eq!(bin_a, bin_b);
        assert!(shared.has_cached_postcard());
    }
}
