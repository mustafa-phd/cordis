use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cordis_core::integrity::blake3_hash;
use cordis_server::sse::SseEvent;
use cordis_wasm_host::manifest::constant_time_eq_32;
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

/// Route path for triggering manual or supervisor-driven `.wasm` hot reloads.
pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";

/// Route path for querying HMR status and reload counters.
pub const HMR_STATUS_ROUTE: &str = "/hmr/status";

/// Route path for streaming live HMR events (`text/event-stream` SSE or length-prefixed `application/x-postcard`).
pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";

/// Upper bounds for O(1) bounded-memory HTTP header validation.
const MAX_HOST_HEADER_BYTES: usize = 128;
const MAX_ORIGIN_HEADER_BYTES: usize = 128;
const MAX_SEC_FETCH_SITE_BYTES: usize = 32;
const MAX_AUTHORIZATION_HEADER_BYTES: usize = 4096;
const MAX_CONTENT_TYPE_HEADER_BYTES: usize = 256;

static TOKEN_FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);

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
/// - `Sec-Fetch-Site` (when present) must be `same-origin` or `none`.
/// - `Origin` (when present) must be an `http`/`https` loopback origin.
/// - `Authorization: Bearer <token>` must match the instance bearer token in constant time.
/// - `POST /hmr/reload` unconditionally requires `Content-Type: application/x-postcard`.
///
/// Wire formats:
/// - `POST /hmr/reload` & `GET /hmr/status`: `application/x-postcard` binary framing (zero JSON).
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

    /// Handles a single `ntex` HTTP request for `/hmr/reload`, `/hmr/status`, or `/hmr/events`.
    pub async fn handle_ntex_request(
        &self,
        req: &web::HttpRequest,
        body: Bytes,
    ) -> web::HttpResponse {
        if let Err(rejected) = self.validate_request_guard(req) {
            return rejected;
        }

        match (req.method().as_str(), req.path()) {
            ("POST", HMR_RELOAD_ROUTE) => self.handle_reload(req, body).await,
            ("GET", HMR_STATUS_ROUTE) => self.handle_status(),
            ("GET", HMR_EVENTS_ROUTE) => self.handle_events(req),
            _ => postcard_response(
                StatusCode::NOT_FOUND,
                &HmrErrorEnvelope::new("not_found", "unknown HMR control route"),
            ),
        }
    }

    fn validate_request_guard(&self, req: &web::HttpRequest) -> Result<(), web::HttpResponse> {
        if !has_valid_loopback_host(req) {
            return Err(postcard_response(
                StatusCode::FORBIDDEN,
                &HmrErrorEnvelope::new(
                    "forbidden_host",
                    "HMR control endpoint requires a loopback Host header (127.0.0.1, localhost, or [::1])",
                ),
            ));
        }

        if !has_valid_sec_fetch_site(req) || !has_valid_origin(req) {
            return Err(postcard_response(
                StatusCode::FORBIDDEN,
                &HmrErrorEnvelope::new(
                    "forbidden_origin",
                    "HMR control endpoint rejected cross-origin or untrusted fetch metadata",
                ),
            ));
        }

        if !self.has_valid_bearer_token(req) {
            return Err(postcard_response(
                StatusCode::UNAUTHORIZED,
                &HmrErrorEnvelope::new("unauthorized", "missing or invalid bearer token"),
            ));
        }

        Ok(())
    }

    fn has_valid_bearer_token(&self, req: &web::HttpRequest) -> bool {
        let Some(raw) = single_header_str(req, "authorization", MAX_AUTHORIZATION_HEADER_BYTES)
        else {
            return false;
        };
        let trimmed = raw.trim();
        let Some(provided) = strip_ascii_prefix_ignore_case(trimmed, "bearer ") else {
            return false;
        };
        if self.auth_token.is_empty() || provided.is_empty() {
            return false;
        }
        let provided_digest = blake3_hash(provided.as_bytes());
        constant_time_eq_32(&self.auth_token_digest, provided_digest.as_bytes())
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

    fn handle_events(&self, req: &web::HttpRequest) -> web::HttpResponse {
        let format = negotiate_wire_format(req);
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

        web::HttpResponse::Ok()
            .set_header("content-type", content_type)
            .set_header("cache-control", "no-cache")
            .streaming(Box::pin(body_stream))
    }

    /// Mounts `/hmr/reload` (`POST`), `/hmr/status` (`GET`), and `/hmr/events` (`GET`)
    /// onto an `ntex` [`web::ServiceConfig`].
    pub fn configure_ntex(self, cfg: &mut web::ServiceConfig) {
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

fn negotiate_wire_format(req: &web::HttpRequest) -> EventWireFormat {
    let Some(accept) = req.headers().get("accept").and_then(|v| v.to_str().ok()) else {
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

fn encode_sse_chunk(env: &HmrEventEnvelope) -> Bytes {
    let json = format_envelope_json(env);
    let event_type = env.event.event_type();
    let frame = SseEvent::with_capacity(json.len() + 48)
        .id(env.seq.to_string())
        .and_then(|ev| ev.event(event_type))
        .map(|ev| ev.data(json).into_bytes())
        .unwrap_or_default();
    Bytes::from(Vec::from(frame))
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

fn generate_ephemeral_token() -> String {
    let mut bytes = [0u8; 32];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        return encode_hex_32(&bytes);
    }

    // Fallback for platforms without `/dev/urandom`: combine 8 independent OS-seeded
    // `RandomState` hashers with timestamp, PID, and a monotonic counter, then whiten via BLAKE3.
    let mut entropy = [0u8; 64];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = TOKEN_FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
    for (idx, chunk) in entropy.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        idx.hash(&mut hasher);
        nanos.hash(&mut hasher);
        pid.hash(&mut hasher);
        seq.hash(&mut hasher);
        *chunk = hasher.finish().to_le_bytes();
    }
    let digest = blake3_hash(&entropy);
    encode_hex_32(digest.as_bytes())
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Extracts a single bounded-length UTF-8 header value; returns `None` if absent, duplicated,
/// oversized, or non-UTF-8.
fn single_header_str<'a>(
    req: &'a web::HttpRequest,
    name: &str,
    max_bytes: usize,
) -> Option<&'a str> {
    let mut iter = req.headers().get_all(name);
    let value = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    if value.as_bytes().len() > max_bytes {
        return None;
    }
    value.to_str().ok()
}

fn has_valid_loopback_host(req: &web::HttpRequest) -> bool {
    let Some(raw) = single_header_str(req, "host", MAX_HOST_HEADER_BYTES) else {
        return false;
    };
    is_loopback_authority(raw.trim())
}

fn has_valid_sec_fetch_site(req: &web::HttpRequest) -> bool {
    for value in req.headers().get_all("sec-fetch-site") {
        if value.as_bytes().len() > MAX_SEC_FETCH_SITE_BYTES {
            return false;
        }
        let Ok(raw) = value.to_str() else {
            return false;
        };
        if !is_allowed_sec_fetch_site(raw.trim()) {
            return false;
        }
    }
    true
}

fn has_valid_origin(req: &web::HttpRequest) -> bool {
    for value in req.headers().get_all("origin") {
        if value.as_bytes().len() > MAX_ORIGIN_HEADER_BYTES {
            return false;
        }
        let Ok(raw) = value.to_str() else {
            return false;
        };
        if !is_valid_loopback_origin(raw.trim()) {
            return false;
        }
    }
    true
}

fn has_valid_postcard_content_type(req: &web::HttpRequest) -> bool {
    let Some(raw) = single_header_str(req, "content-type", MAX_CONTENT_TYPE_HEADER_BYTES) else {
        return false;
    };
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE)
}

fn is_allowed_sec_fetch_site(value: &str) -> bool {
    value.eq_ignore_ascii_case("same-origin") || value.eq_ignore_ascii_case("none")
}

fn is_valid_loopback_origin(origin: &str) -> bool {
    let authority = if let Some(rest) = strip_ascii_prefix_ignore_case(origin, "http://") {
        rest
    } else if let Some(rest) = strip_ascii_prefix_ignore_case(origin, "https://") {
        rest
    } else {
        return false;
    };
    is_loopback_authority(authority)
}

/// Validates a loopback `host[:port]` authority (`127.0.0.1`, `localhost`, or `[::1]`) in O(1)
/// time with zero regular expressions.
fn is_loopback_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.len() > MAX_HOST_HEADER_BYTES {
        return false;
    }

    if authority.starts_with('[') {
        if authority == "[::1]" {
            return true;
        }
        if let Some(port) = authority.strip_prefix("[::1]:") {
            return is_valid_port(port);
        }
        return false;
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };

    let is_loopback_host = host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost");
    if !is_loopback_host {
        return false;
    }

    match port_opt {
        Some(port) => is_valid_port(port),
        None => true,
    }
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    let (head, tail) = s.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_tokens_are_64_hex_chars_and_unique() {
        let t1 = generate_ephemeral_token();
        let t2 = generate_ephemeral_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(t2.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(t1, t2);
    }

    #[test]
    fn loopback_authority_accepts_only_loopback_hosts_and_valid_ports() {
        for valid in [
            "127.0.0.1",
            "127.0.0.1:80",
            "127.0.0.1:65535",
            "localhost",
            "LOCALHOST",
            "localhost:3000",
            "[::1]",
            "[::1]:8080",
        ] {
            assert!(
                is_loopback_authority(valid),
                "expected loopback authority to be accepted: {valid}"
            );
        }

        for invalid in [
            "",
            "0.0.0.0",
            "127.0.0.2",
            "evil.example",
            "evil.example:8080",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "127.0.0.1@evil.example",
            "user@127.0.0.1",
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:abc",
            "127.0.0.1:80:80",
            "127.0.0.1:80/path",
            "::1",
            "[::1]:",
            "[::1]:0",
            "[::1]:99999",
            "[::2]",
        ] {
            assert!(
                !is_loopback_authority(invalid),
                "expected non-loopback or malformed authority to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn loopback_origin_validation_accepts_only_http_https_loopback() {
        for valid in [
            "http://127.0.0.1",
            "http://127.0.0.1:3000",
            "https://127.0.0.1:8443",
            "http://localhost",
            "HTTPS://LOCALHOST:5173",
            "http://[::1]",
            "https://[::1]:8080",
        ] {
            assert!(
                is_valid_loopback_origin(valid),
                "expected loopback origin to be accepted: {valid}"
            );
        }

        for invalid in [
            "",
            "null",
            "https://evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1:3000/path",
            "http://user@127.0.0.1:3000",
            "file://localhost",
            "ws://127.0.0.1:3000",
            "javascript://localhost",
        ] {
            assert!(
                !is_valid_loopback_origin(invalid),
                "expected untrusted origin to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn sec_fetch_site_accepts_only_same_origin_and_none() {
        assert!(is_allowed_sec_fetch_site("same-origin"));
        assert!(is_allowed_sec_fetch_site("SAME-ORIGIN"));
        assert!(is_allowed_sec_fetch_site("none"));
        assert!(is_allowed_sec_fetch_site("NONE"));

        for invalid in ["", "cross-site", "same-site", "same-origin, cross-site"] {
            assert!(
                !is_allowed_sec_fetch_site(invalid),
                "expected Sec-Fetch-Site to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn encode_event_chunk_formats_sse_frames_via_cordis_server_sse_event() {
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
