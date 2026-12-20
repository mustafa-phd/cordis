use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ntex::http::StatusCode;
use ntex::util::Bytes;
use ntex::web;

use crate::protocol::{
    decode_postcard, encode_postcard, HmrErrorEnvelope, HmrReloadRequest, HmrReloadResponse,
    POSTCARD_CONTENT_TYPE,
};
use crate::watcher::WasmHmr;

/// Route path for triggering manual or supervisor-driven `.wasm` hot reloads.
pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";

/// Route path for querying HMR status and reload counters.
pub const HMR_STATUS_ROUTE: &str = "/hmr/status";

/// Returns a loopback-only (`127.0.0.1`) [`SocketAddr`] for binding the HMR control server.
pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Optional loopback-only `ntex` binary control endpoint for [`WasmHmr`].
///
/// Exchanges `postcard` (`application/x-postcard`) envelopes exclusively with zero JSON.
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

    /// Handles a single `ntex` HTTP request for `/hmr/reload` or `/hmr/status`
    /// using `application/x-postcard` binary framing (zero JSON).
    pub async fn handle_ntex_request(
        &self,
        req: &web::HttpRequest,
        body: Bytes,
    ) -> web::HttpResponse {
        match (req.method().as_str(), req.path()) {
            ("POST", HMR_RELOAD_ROUTE) => self.handle_reload(req, body).await,
            ("GET", HMR_STATUS_ROUTE) => self.handle_status(),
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

    /// Mounts `/hmr/reload` (`POST`) and `/hmr/status` (`GET`) onto an `ntex` [`web::ServiceConfig`].
    pub fn configure_ntex(self, cfg: &mut web::ServiceConfig) {
        let reload_ctrl = self.clone();
        cfg.route(
            HMR_RELOAD_ROUTE,
            web::post().to(move |req: web::HttpRequest, body: Bytes| {
                let ctrl = reload_ctrl.clone();
                async move { ctrl.handle_ntex_request(&req, body).await }
            }),
        );
        let status_ctrl = self;
        cfg.route(
            HMR_STATUS_ROUTE,
            web::get().to(move |req: web::HttpRequest| {
                let ctrl = status_ctrl.clone();
                async move { ctrl.handle_ntex_request(&req, Bytes::new()).await }
            }),
        );
    }

    /// Binds an `ntex` HTTP server strictly on loopback (`127.0.0.1:<port>`) so external hosts
    /// cannot trigger plugin reloads.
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

fn postcard_response<T: serde::Serialize>(status: StatusCode, payload: &T) -> web::HttpResponse {
    let bytes = encode_postcard(payload).unwrap_or_default();
    web::HttpResponse::builder(status)
        .set_header("content-type", POSTCARD_CONTENT_TYPE)
        .body(bytes)
}
