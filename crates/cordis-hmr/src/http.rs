use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::stream;
use ntex::http::StatusCode;
use ntex::util::Bytes;
use ntex::web;
use tokio::sync::broadcast;

use crate::protocol::{
    HmrErrorEnvelope, HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, POSTCARD_CONTENT_TYPE,
    ReloadEvent, SSE_CONTENT_TYPE, decode_postcard, encode_postcard, encode_postcard_frame,
};
use crate::watcher::WasmHmr;

/// Route path for triggering manual or supervisor-driven `.wasm` hot reloads.
pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";

/// Route path for querying HMR status and reload counters.
pub const HMR_STATUS_ROUTE: &str = "/hmr/status";

/// Route path for streaming live HMR events (`text/event-stream` SSE or length-prefixed `application/x-postcard`).
pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";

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
/// - `POST /hmr/reload` & `GET /hmr/status`: `application/x-postcard` binary framing (zero JSON).
/// - `GET /hmr/events`: negotiates `text/event-stream` (SSE with JSON payload) when `Accept`
///   contains `text/event-stream`, or length-prefixed `application/x-postcard` binary frames otherwise.
#[derive(Clone)]
pub struct HmrHttpControl {
    hmr: WasmHmr,
}

impl HmrHttpControl {
    /// Creates a new [`HmrHttpControl`] backed by `hmr`.
    pub fn new(hmr: WasmHmr) -> Self {
        Self { hmr }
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

    async fn handle_reload(&self, req: &web::HttpRequest, body: Bytes) -> web::HttpResponse {
        if let Some(ct) = req.headers().get("content-type") {
            let valid = ct
                .to_str()
                .map(|v| {
                    v.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE)
                })
                .unwrap_or(false);
            if !valid {
                return postcard_response(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    &HmrErrorEnvelope::new(
                        "unsupported_media_type",
                        "HMR control endpoint requires application/x-postcard",
                    ),
                );
            }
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
            self.hmr.subscribe_with_replay(last_event_id);

        let mut initial = VecDeque::with_capacity(missed.len() + 2);
        initial.push_back(HmrEventEnvelope {
            seq: latest_seq,
            timestamp_ms: now_epoch_ms(),
            event: ReloadEvent::Connected { latest_seq },
        });
        if needs_full_reload {
            initial.push_back(HmrEventEnvelope {
                seq: latest_seq,
                timestamp_ms: now_epoch_ms(),
                event: ReloadEvent::FullReload {
                    reason: format!(
                        "requested Last-Event-ID {} was evicted from the bounded replay buffer (latest_seq={latest_seq})",
                        last_event_id.unwrap_or(0)
                    ),
                },
            });
        } else {
            for env in missed {
                initial.push_back(env);
            }
        }

        struct StreamState {
            format: EventWireFormat,
            initial: VecDeque<HmrEventEnvelope>,
            rx: broadcast::Receiver<HmrEventEnvelope>,
            last_seq: u64,
        }

        let state = StreamState {
            format,
            initial,
            rx,
            last_seq: latest_seq,
        };

        let body_stream = stream::unfold(state, |mut st| async move {
            if let Some(env) = st.initial.pop_front() {
                let bytes = encode_event_chunk(st.format, &env);
                return Some((Ok::<Bytes, std::io::Error>(bytes), st));
            }
            match st.rx.recv().await {
                Ok(env) => {
                    st.last_seq = env.seq;
                    let bytes = encode_event_chunk(st.format, &env);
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

fn encode_event_chunk(format: EventWireFormat, env: &HmrEventEnvelope) -> Bytes {
    match format {
        EventWireFormat::Sse => {
            let json = format_envelope_json(env);
            let event_type = env.event.event_type();
            let mut frame = String::with_capacity(json.len() + 48);
            let _ = write!(
                frame,
                "id: {}\nevent: {}\ndata: {}\n\n",
                env.seq, event_type, json
            );
            Bytes::from(frame)
        }
        EventWireFormat::Postcard => Bytes::from(encode_postcard_frame(env).unwrap_or_default()),
    }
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
