//! Reverse proxy middleware (`server:proxy`) over `std:http` and `std:server`.

use std::collections::{BTreeMap, BTreeSet};

pub use cordis_http::ssrf::{is_blocked_hostname, is_private_ipv4, is_private_ipv6};
use cordis_http::{HeaderPatch, HttpHeaders};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::body::Headers;
use crate::http::{HOP_BY_HOP_HEADERS, collect_blocked_headers};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub target: String,
    pub path_rewrite: Option<BTreeMap<String, String>>,
    pub change_origin: bool,
    pub ws: bool,
    pub xfwd: bool,
    pub isolate_origin: bool,
    pub allow_private_targets: bool,
    pub timeout_ms: Option<u64>,
    pub request_headers: BTreeMap<String, String>,
}
impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            target: String::new(),
            path_rewrite: None,
            change_origin: true,
            ws: false,
            xfwd: false,
            isolate_origin: false,
            allow_private_targets: false,
            timeout_ms: None,
            request_headers: BTreeMap::new(),
        }
    }
}

impl ProxyConfig {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            ..Self::default()
        }
    }
}

pub fn validate_target_url(raw: &str, allow_private: bool) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
        return None;
    }
    if !allow_private {
        match url.host()? {
            Host::Domain(d) if is_blocked_hostname(d) => return None,
            Host::Ipv4(ip) if is_private_ipv4(ip) => return None,
            Host::Ipv6(ip) if is_private_ipv6(ip) => return None,
            _ => {}
        }
    }
    Some(url)
}

pub fn forward_request_headers(
    headers: &Headers,
    sources: &BTreeMap<String, String>,
    extra: &[&str],
) -> HeaderPatch {
    let mut blocked: BTreeSet<String> = collect_blocked_headers(headers.iter(), HOP_BY_HOP_HEADERS);
    blocked.extend(extra.iter().map(|s| (*s).to_owned()));
    let mut patch = HeaderPatch::new();
    for (k, v) in headers.iter() {
        let lower = k.to_ascii_lowercase();
        if !blocked.contains(&lower) {
            patch = patch.set(lower, v.to_owned());
        }
    }
    for (out_k, in_k) in sources {
        if let Some(v) = headers.get(in_k) {
            patch = patch.set(out_k.clone(), v);
        }
    }
    patch
}

pub fn filter_response_headers(upstream: &HttpHeaders, isolate_origin: bool) -> Headers {
    let mut blocked = collect_blocked_headers(upstream.iter(), HOP_BY_HOP_HEADERS);
    blocked.insert("content-length".into());
    let mut out = Headers::new();
    for (k, v) in upstream.iter() {
        let lower = k.to_ascii_lowercase();
        if !blocked.contains(&lower) && !(isolate_origin && lower == "set-cookie") {
            out.append(&lower, v);
        }
    }
    out
}

pub fn resolve_upstream_url(
    base: &Url,
    path: &str,
    raw_query: Option<&str>,
    rules: Option<&BTreeMap<String, String>>,
) -> Url {
    let rewritten = rules
        .and_then(|r| {
            r.iter().find_map(|(from, to)| {
                path.strip_prefix(from.as_str())
                    .map(|rest| format!("{to}{rest}"))
            })
        })
        .unwrap_or_else(|| path.to_owned());
    let mut url = base.clone();
    let (bp, rp) = (
        base.path().trim_end_matches('/'),
        rewritten.trim_start_matches('/'),
    );
    url.set_path(&match (bp.is_empty(), rp.is_empty()) {
        (true, _) => format!("/{rp}"),
        (false, true) => bp.to_owned(),
        (false, false) => format!("{bp}/{rp}"),
    });
    url.set_query(raw_query);
    url
}

#[cfg(not(target_arch = "wasm32"))]
mod runtime {
    use bytes::Bytes;
    use cordis_core::Context;
    use cordis_http::{
        BodyChunk, Http, HttpConfig, RedirectMode, RequestBody, RequestConfig, WebSocketInit,
        WsMessage as ClientWs,
    };
    use futures_util::StreamExt;
    use std::sync::Arc;

    use super::*;
    use crate::body::{HttpResponseData, Request, Response};
    use crate::protocol::{HttpError, RouteOptions, ServerError, WsAcceptOptions};
    use crate::server::{
        HttpMiddleware, HttpRoute, Server, WsOptionsAcceptFn, WsOptionsHandler, WsRoute,
    };
    use crate::websocket::WsMessage;

    pub type ProxyError = ServerError;

    pub struct ProxyHandle {
        pub http: Arc<HttpRoute>,
        pub ws: Option<Arc<WsRoute>>,
    }

    struct ProxyState {
        http: cordis_core::Scoped<Http>,
        base: Url,
        cfg: ProxyConfig,
    }

    pub fn register(ctx: &Context, config: ProxyConfig) -> Result<ProxyHandle, ProxyError> {
        let server = ctx
            .get_named::<Server>("std:server")
            .ok_or_else(|| ServerError::internal("std:server not registered"))?;
        let http = ctx
            .get_named::<Http>("std:http")
            .ok_or_else(|| ServerError::internal("std:http not registered"))?;
        let base =
            validate_target_url(&config.target, config.allow_private_targets).ok_or_else(|| {
                ServerError::internal(format!("invalid proxy target: {}", config.target))
            })?;
        let ws_enabled = config.ws;
        let st = Arc::new(ProxyState {
            http,
            base,
            cfg: config,
        });
        let st_h = Arc::clone(&st);
        let http_mw: HttpMiddleware = Arc::new(move |req, res, _| {
            let st = Arc::clone(&st_h);
            Box::pin(async move { proxy_http(&st, req, res).await })
        });
        let http_route = server.all(ctx, "/*path", http_mw, RouteOptions::new())?;
        let ws_route = if ws_enabled {
            let ws_h: WsOptionsHandler = Arc::new(move |req, accept| {
                let st = Arc::clone(&st);
                Box::pin(async move { proxy_ws(&st, req, accept).await })
            });
            Some(server.ws_with_options(ctx, "/*path", Some(ws_h), RouteOptions::new())?)
        } else {
            None
        };
        Ok(ProxyHandle {
            http: http_route,
            ws: ws_route,
        })
    }

    fn upstream_url(st: &ProxyState, req: &Request, ws: bool) -> Option<Url> {
        let mut url = resolve_upstream_url(
            &st.base,
            req.path(),
            req.url().split_once('?').map(|(_, q)| q),
            st.cfg.path_rewrite.as_ref(),
        );
        if ws {
            let _ = url.set_scheme(if matches!(url.scheme(), "https" | "wss") {
                "wss"
            } else {
                "ws"
            });
        }
        validate_target_url(url.as_str(), st.cfg.allow_private_targets)
    }

    async fn proxy_http(
        st: &ProxyState,
        req: Request,
        res: Response,
    ) -> Result<Option<HttpResponseData>, ServerError> {
        let url = upstream_url(st, &req, false)
            .ok_or_else(|| HttpError::new(502, Some("blocked upstream target")))?;
        let mut patch = forward_request_headers(
            &req.headers(),
            &st.cfg.request_headers,
            &["host", "content-length"],
        );
        if st.cfg.xfwd {
            if let Some(ip) = req.remote_addr() {
                patch = patch.set(
                    "x-forwarded-for",
                    req.header("x-forwarded-for")
                        .map_or_else(|| ip.to_owned(), |p| format!("{p}, {ip}")),
                );
            }
            if let Some(host) = req.header("host") {
                patch = patch.set("x-forwarded-host", host);
            }
        }
        let body = req.bytes().await?;
        let mut req_cfg = RequestConfig::new();
        req_cfg.method = Some(req.method().to_owned());
        req_cfg.redirect = RedirectMode::Manual;
        req_cfg.block_private_ips = !st.cfg.allow_private_targets;
        if !body.is_empty() {
            req_cfg.body = RequestBody::Bytes {
                data: body.into(),
                content_type: req.header("content-type"),
            };
        }
        req_cfg.config = HttpConfig {
            headers: patch,
            timeout: st.cfg.timeout_ms,
            ..HttpConfig::default()
        };
        let uresp = st
            .http
            .request(url.as_str(), req_cfg)
            .await
            .map_err(|e| HttpError::new(502, Some(format!("upstream error: {e}"))))?;
        res.status(uresp.status);
        for (k, v) in filter_response_headers(&uresp.headers, st.cfg.isolate_origin).iter() {
            res.append_header(k, v);
        }
        res.stream(Box::pin(uresp.chunk_stream().map(|r| match r {
            Ok(BodyChunk::Ntex(b)) => Ok(Bytes::copy_from_slice(&b)),
            Ok(BodyChunk::Bytes(b)) => Ok(b),
            Err(e) => Err(ServerError::internal(e.to_string())),
        })));
        Ok(None)
    }

    async fn proxy_ws(
        st: &ProxyState,
        req: Request,
        accept: WsOptionsAcceptFn,
    ) -> Result<Option<HttpResponseData>, ServerError> {
        let Some(ws_url) = upstream_url(st, &req, true) else {
            return Ok(Some(HttpResponseData::new(502, Bytes::new())));
        };
        let patch = forward_request_headers(
            &req.headers(),
            &st.cfg.request_headers,
            &[
                "host",
                "sec-websocket-key",
                "sec-websocket-version",
                "sec-websocket-extensions",
                "sec-websocket-accept",
            ],
        );
        let init = WebSocketInit {
            block_private_ips: !st.cfg.allow_private_targets,
            ..WebSocketInit::default()
        };
        let up = st
            .http
            .ws_with_init(
                ws_url.as_str(),
                init,
                Some(HttpConfig {
                    headers: patch,
                    ..HttpConfig::default()
                }),
            )
            .map_err(|e| HttpError::new(502, Some(format!("WS upstream error: {e}"))))?;
        let info = up
            .ready()
            .await
            .map_err(|e| HttpError::new(502, Some(format!("WS ready error: {e}"))))?;
        let client = accept(WsAcceptOptions {
            protocol: info.protocol,
            headers: Vec::new(),
        })
        .await?;
        let (u1, c1) = (up.clone(), client.clone());
        ntex::rt::spawn(async move {
            while let Some(m) = c1.recv().await {
                let cm = match m {
                    WsMessage::Text(t) => ClientWs::Text(t),
                    WsMessage::Binary(b) => ClientWs::Binary(b),
                };
                if u1.send(cm).is_err() {
                    c1.close(Some(1013), None);
                    break;
                }
            }
            u1.close(1000, "");
        });
        ntex::rt::spawn(async move {
            while let Some(Ok(m)) = up.recv().await {
                let cm = match m {
                    ClientWs::Text(t) => WsMessage::Text(t),
                    ClientWs::Binary(b) => WsMessage::Binary(b),
                    ClientWs::Close { code, reason } => {
                        client.close(Some(code), (!reason.is_empty()).then_some(reason));
                        break;
                    }
                    _ => continue,
                };
                if client.send(cm).is_err() {
                    break;
                }
            }
        });
        Ok(None)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{ProxyError, ProxyHandle, register};
