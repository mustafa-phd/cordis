//! Native `cordis-server` and `cordis-http` integration for `cordis_server::proxy`.

use cordis_core::lock::{read, write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use crate::body::{BodyChunk as ServerBodyChunk, BoxChunkStream, NativeIncomingBody};
use crate::{
    HttpMiddleware, HttpResponseData, HttpRoute, RouteOptions, Server, ServerError,
    WsAcceptOptions, WsMessage, WsOptionsHandler, WsRoute, WsSendError,
};
use cordis_core::Context;
use cordis_http::{
    BodyChunk as ClientBodyChunk, Http, HttpConfig, HttpError as ClientHttpError, HttpErrorCode,
    RedirectMode, RequestBody, RequestConfig, SsrfDnsCache, WebSocketInit,
    WsMessage as ClientWsMessage,
};
use futures_util::StreamExt;
use url::Url;

use super::config::{ProxyConfig, ProxyError};
use super::headers::{
    RESERVED_REQUEST_HEADERS, WS_HANDSHAKE_HEADERS, filter_response_headers,
    forward_request_headers, sanitize_ws_close_code,
};
use super::policy::{Policy, TargetKind};

/// Handle owning the registered HTTP and WebSocket proxy routes and live policy cell.
pub struct ProxyHandle {
    policy: Arc<RwLock<Arc<Policy>>>,
    pub http_route: Arc<HttpRoute>,
    pub ws_route: Arc<WsRoute>,
}

impl ProxyHandle {
    /// Atomically swaps the forwarding policy for all subsequent requests and WebSocket connections.
    /// In-flight HTTP requests and already-open WebSockets continue using the policy captured when they started.
    pub fn update(&self, config: ProxyConfig) -> Result<(), ProxyError> {
        let next = Arc::new(Policy::new(&config)?);
        *write(&self.policy) = next;
        Ok(())
    }

    /// Returns a snapshot of the currently active [`Policy`].
    pub fn policy(&self) -> Arc<Policy> {
        Arc::clone(&read(&self.policy))
    }

    /// Unregisters both HTTP and WebSocket proxy routes (idempotent).
    pub fn dispose(&self) {
        self.http_route.dispose();
        self.ws_route.dispose();
    }
}

/// Registers the `server:proxy` HTTP and WebSocket reverse-proxy routes on `std:server`
/// using `std:http` from `ctx`.
pub fn register(ctx: &Context, config: ProxyConfig) -> Result<ProxyHandle, ProxyError> {
    let initial_policy = Arc::new(Policy::new(&config)?);
    let policy_cell = Arc::new(RwLock::new(initial_policy));

    let server = ctx
        .get_named::<Server>("std:server")
        .ok_or_else(|| ProxyError::Server("std:server service is not registered".to_owned()))?;
    let http_base = ctx
        .get_named::<Http>("std:http")
        .ok_or_else(|| ProxyError::Server("std:http service is not registered".to_owned()))?;
    let http = http_base.for_context(ctx);

    let prefix = server.resolve_intercept().path.unwrap_or_default();
    let dns_cache = SsrfDnsCache::new();

    // HTTP reverse proxy route: `ALL {/*path}`
    let http_policy = Arc::clone(&policy_cell);
    let http_prefix = prefix.clone();
    let http_client = http.clone();
    let http_dns_cache = dns_cache.clone();
    let http_handler: HttpMiddleware = Arc::new(move |req, res, _next| {
        let policy_cell = Arc::clone(&http_policy);
        let prefix = http_prefix.clone();
        let http = http_client.clone();
        let dns_cache = http_dns_cache.clone();
        Box::pin(async move {
            let policy = Arc::clone(&read(&policy_cell));
            let Some(url) = policy.locate(req.path(), req.url(), &prefix, &["http", "https"])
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

            let method = req.method().to_owned();
            let body_limit_exceeded = Arc::new(AtomicBool::new(false));
            // Enforce server `bodyLimit` up front on Content-Length and incrementally while
            // streaming request payloads to upstream for any HTTP method (including DELETE, etc.).
            let body = match req.take_native_body().await? {
                NativeIncomingBody::Empty => RequestBody::Empty,
                NativeIncomingBody::Buffered(bytes) => RequestBody::bytes(bytes),
                NativeIncomingBody::Stream(stream) => {
                    let exceeded = Arc::clone(&body_limit_exceeded);
                    let mapped = stream.map(move |item| match item {
                        Ok(ServerBodyChunk::Ntex(b)) => Ok(ClientBodyChunk::Ntex(b)),
                        Ok(ServerBodyChunk::Bytes(b)) => Ok(ClientBodyChunk::Bytes(b)),
                        Err(err) => {
                            if matches!(err, ServerError::Http(ref http_err) if http_err.status == 413)
                            {
                                exceeded.store(true, Ordering::Release);
                            }
                            Err(ClientHttpError::new(
                                err.to_string(),
                                Some(HttpErrorCode::Aborted),
                                None,
                                None,
                                None,
                                None,
                                None,
                            ))
                        }
                    });
                    RequestBody::ntex_stream(mapped)
                }
            };

            let forwarded = req.with_headers(|incoming_headers| {
                forward_request_headers(incoming_headers, &policy, RESERVED_REQUEST_HEADERS)
            });

            let mut req_cfg = RequestConfig::new();
            req_cfg.method = Some(method);
            req_cfg.redirect = RedirectMode::Manual;
            req_cfg.body = body;
            req_cfg.pinned_addrs = pinned_addrs;
            req_cfg.block_private_ips = enforce_ssrf;
            req_cfg.config = HttpConfig {
                headers: forwarded,
                ..HttpConfig::default()
            };

            let upstream_resp = match http.request(url.as_str(), req_cfg).await {
                Ok(resp) => {
                    if body_limit_exceeded.load(Ordering::Acquire) {
                        return Err(crate::HttpError::payload_too_large().into());
                    }
                    resp
                }
                Err(err) => {
                    if body_limit_exceeded.load(Ordering::Acquire) {
                        return Err(crate::HttpError::payload_too_large().into());
                    }
                    if is_ssrf_http_error(&err) {
                        return Ok(Some(
                            HttpResponseData::empty(400).with_status_text("Bad Request"),
                        ));
                    }
                    if err.code() == Some(HttpErrorCode::Timeout) {
                        return Ok(Some(
                            HttpResponseData::empty(504).with_status_text("Gateway Timeout"),
                        ));
                    }
                    return Ok(Some(
                        HttpResponseData::empty(502).with_status_text("Bad Gateway"),
                    ));
                }
            };

            let status = upstream_resp.status;
            let status_text = upstream_resp.status_text.clone();
            let mut headers =
                filter_response_headers(&upstream_resp.headers, policy.isolate_origin);
            if upstream_resp.headers.get("content-encoding").is_none()
                && upstream_resp.headers.get("transfer-encoding").is_none()
                && let Some(cl) = upstream_resp.headers.get("content-length")
            {
                headers.set("content-length", cl);
            }

            res.set_status(status);
            res.set_status_text(status_text);
            res.with_headers_mut(|h| {
                for (k, v) in headers.iter() {
                    h.append(k, v);
                }
            });

            let upstream_stream = upstream_resp.chunk_stream();
            let mapped: BoxChunkStream = Box::pin(upstream_stream.map(|item| match item {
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

    // WebSocket reverse proxy route: `WS {/*path}`
    let ws_policy = Arc::clone(&policy_cell);
    let ws_prefix = prefix;
    let ws_http = http;
    let ws_dns_cache = dns_cache;
    let ws_max_payload = server.ws_config().max_payload;
    let ws_handler: WsOptionsHandler = Arc::new(move |req, accept| {
        let policy_cell = Arc::clone(&ws_policy);
        let prefix = ws_prefix.clone();
        let http = ws_http.clone();
        let dns_cache = ws_dns_cache.clone();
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
            convert_http_to_ws_scheme(&mut ws_url);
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

            let forwarded_patch = req.with_headers(|incoming_headers| {
                forward_request_headers(incoming_headers, &policy, WS_HANDSHAKE_HEADERS)
            });

            let ws_init = WebSocketInit {
                max_payload: Some(ws_max_payload),
                channel_capacity: Some(WS_RELAY_CHANNEL_CAPACITY),
                pinned_addrs,
                block_private_ips: enforce_ssrf,
                ..WebSocketInit::default()
            };
            let override_cfg = HttpConfig {
                headers: forwarded_patch,
                ..HttpConfig::default()
            };

            let upstream = match http.ws_with_init(ws_url.as_str(), ws_init, Some(override_cfg)) {
                Ok(ws) => ws,
                Err(_) => {
                    return Ok(Some(
                        HttpResponseData::empty(502).with_status_text("Bad Gateway"),
                    ));
                }
            };

            // Wait for the upstream WebSocket handshake (including `http/websocket` interceptors,
            // `proxy_agent` / `no_proxy` tunneling, TLS, and timeout) before accepting downstream.
            let open_info = match upstream.ready().await {
                Ok(info) => info,
                Err(err) => {
                    if is_ssrf_http_error(&err) {
                        return Ok(Some(
                            HttpResponseData::empty(400).with_status_text("Bad Request"),
                        ));
                    }
                    if err.code() == Some(HttpErrorCode::Timeout) {
                        return Ok(Some(
                            HttpResponseData::empty(504).with_status_text("Gateway Timeout"),
                        ));
                    }
                    return Ok(Some(
                        HttpResponseData::empty(502).with_status_text("Bad Gateway"),
                    ));
                }
            };

            let mut accept_options = WsAcceptOptions::new();
            if let Some(proto) = open_info.protocol {
                accept_options = accept_options.with_protocol(proto);
            }
            let downstream = match accept(accept_options).await {
                Ok(ds) => ds,
                Err(err) => {
                    // Tear down the already-open upstream connection cleanly without leaking tasks.
                    upstream.close(1000, "");
                    return Err(err);
                }
            };

            let upstream_for_msg = upstream.clone();
            let ds_for_msg = downstream.clone();
            downstream.on_message(move |msg| {
                let client_msg = match msg {
                    WsMessage::Text(t) => ClientWsMessage::Text(t),
                    WsMessage::Binary(b) => ClientWsMessage::Binary(b),
                };
                if let Err(err) = upstream_for_msg.send(client_msg)
                    && err.message().contains("queue full")
                {
                    ds_for_msg.close(Some(1013), Some("upstream backpressure".to_owned()));
                }
            });

            let upstream_for_close = upstream.clone();
            downstream.on_close(move |code, reason| {
                let safe_code = sanitize_ws_close_code(code.unwrap_or(1000));
                upstream_for_close.close(safe_code, &reason);
            });

            let ds_reader = downstream.clone();
            ntex::rt::spawn(async move {
                let mut closed = false;
                while let Some(item) = upstream.recv().await {
                    match item {
                        Ok(ClientWsMessage::Text(t)) => {
                            if let Err(WsSendError::Closed) = ds_reader.send_text_async(t).await {
                                closed = true;
                                break;
                            }
                        }
                        Ok(ClientWsMessage::Binary(b)) => {
                            if let Err(WsSendError::Closed) = ds_reader.send_binary_async(b).await {
                                closed = true;
                                break;
                            }
                        }
                        Ok(ClientWsMessage::Ping(_)) | Ok(ClientWsMessage::Pong(_)) => {}
                        Ok(ClientWsMessage::Close { code, reason }) => {
                            let safe_code = sanitize_ws_close_code(code);
                            ds_reader.close(
                                Some(safe_code),
                                if reason.is_empty() {
                                    None
                                } else {
                                    Some(reason)
                                },
                            );
                            closed = true;
                            break;
                        }
                        Err(err) => {
                            if err.message().contains("too large")
                                || err.message().contains("too big")
                            {
                                ds_reader.close(Some(1009), Some("Message too big".to_owned()));
                            } else {
                                ds_reader.close(Some(1011), Some("upstream error".to_owned()));
                            }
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

const WS_RELAY_CHANNEL_CAPACITY: usize = 256;

fn convert_http_to_ws_scheme(url: &mut Url) {
    match url.scheme() {
        "http" => {
            let _ = url.set_scheme("ws");
        }
        "https" => {
            let _ = url.set_scheme("wss");
        }
        _ => {}
    }
}

fn is_ssrf_http_error(err: &ClientHttpError) -> bool {
    err.code() == Some(HttpErrorCode::ConfigError) && err.message().contains("SSRF blocked:")
}
