//! Native `cordis-server` and `cordis-http` integration for `cordis-server-proxy`.

use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use cordis_core::Context;
use cordis_http::{
    merge_headers, Http, HttpConfig, HttpErrorCode, RedirectMode, RequestBody, RequestConfig,
};
use cordis_server::{
    HttpMiddleware, HttpResponseData, HttpRoute, RouteOptions, Server, WsHandler, WsMessage,
    WsRoute,
};
use ntex::http::header::{HeaderName, HeaderValue};
use ntex::util::Bytes as NtexBytes;
use ntex::ws::{CloseCode, CloseReason, Frame, Message, WsClient, WsClientConfig};
use ntex::SharedCfg;
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::config::{ProxyConfig, ProxyError};
use crate::headers::{
    filter_response_headers, forward_request_headers_with_forwarded, sanitize_ws_close_code,
    RESERVED_REQUEST_HEADERS, WS_HANDSHAKE_HEADERS,
};
use crate::policy::Policy;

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
        *self.policy.write().unwrap() = next;
        Ok(())
    }

    /// Returns a snapshot of the currently active [`Policy`].
    pub fn policy(&self) -> Arc<Policy> {
        Arc::clone(&self.policy.read().unwrap())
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

    // HTTP reverse proxy route: `ALL {/*path}`
    let http_policy = Arc::clone(&policy_cell);
    let http_prefix = prefix.clone();
    let http_client = http.clone();
    let http_handler: HttpMiddleware = Arc::new(move |req, _res, _next| {
        let policy_cell = Arc::clone(&http_policy);
        let prefix = http_prefix.clone();
        let http = http_client.clone();
        Box::pin(async move {
            let policy = Arc::clone(&policy_cell.read().unwrap());
            let Some(url) = policy.locate(req.path(), req.url(), &prefix, &["http", "https"])
            else {
                return Ok(Some(
                    HttpResponseData::empty(400).with_status_text("Bad Request"),
                ));
            };

            let method = req.method().to_owned();
            let has_body = matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            let body = if has_body {
                // Enforce server `bodyLimit` before contacting upstream so 413 propagates cleanly.
                let bytes = req.bytes().await?;
                if bytes.is_empty() {
                    RequestBody::Empty
                } else {
                    RequestBody::bytes(bytes)
                }
            } else {
                RequestBody::Empty
            };

            let incoming_headers = req.headers();
            let forwarded_info = req.forwarded_info();
            let forwarded = forward_request_headers_with_forwarded(
                &incoming_headers,
                &policy,
                RESERVED_REQUEST_HEADERS,
                Some(&forwarded_info),
            );

            let mut req_cfg = RequestConfig::new();
            req_cfg.method = Some(method);
            req_cfg.redirect = RedirectMode::Manual;
            req_cfg.body = body;
            req_cfg.config = HttpConfig {
                headers: forwarded,
                timeout: policy.timeout,
                ..HttpConfig::default()
            };

            let upstream_resp = match http.request(url.as_str(), req_cfg).await {
                Ok(resp) => resp,
                Err(err) => {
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
            let headers = filter_response_headers(&upstream_resp.headers, policy.isolate_origin);
            let resp_body = match upstream_resp.bytes().await {
                Ok(b) => b.to_vec(),
                Err(err) => {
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

            Ok(Some(HttpResponseData {
                status,
                status_text,
                headers,
                body: resp_body,
            }))
        })
    });

    let http_route = server
        .all(ctx, "{/*path}", http_handler, RouteOptions::new())
        .map_err(|e| ProxyError::Server(e.to_string()))?;

    // WebSocket reverse proxy route: `WS {/*path}`
    let ws_policy = Arc::clone(&policy_cell);
    let ws_prefix = prefix;
    let ws_http = http;
    let ws_handler: WsHandler = Arc::new(move |req, accept| {
        let policy_cell = Arc::clone(&ws_policy);
        let prefix = ws_prefix.clone();
        let http = ws_http.clone();
        Box::pin(async move {
            let policy = Arc::clone(&policy_cell.read().unwrap());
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

            let incoming_headers = req.headers();
            let forwarded_info = req.forwarded_info();
            let forwarded_patch = forward_request_headers_with_forwarded(
                &incoming_headers,
                &policy,
                WS_HANDSHAKE_HEADERS,
                Some(&forwarded_info),
            );
            let resolved_http_cfg = http.resolve_config(Some(&HttpConfig {
                headers: forwarded_patch,
                timeout: policy.timeout,
                ..HttpConfig::default()
            }));
            let ws_timeout_ms = policy.timeout.or(resolved_http_cfg.timeout);
            let merged_headers = merge_headers([&resolved_http_cfg.headers]);

            // Connect to the upstream WebSocket on the current ntex worker thread so we know
            // whether the upstream handshake succeeded before calling `accept()`.
            let (open_tx, open_rx) = oneshot::channel::<Result<UpstreamWsChannels, String>>();
            let target_url_str = ws_url.to_string();
            let header_pairs: Vec<(String, String)> = merged_headers
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();

            ntex::rt::spawn(async move {
                let mut ws_cfg = WsClientConfig::new();
                for (k, v) in header_pairs {
                    if let (Ok(name), Ok(val)) =
                        (HeaderName::from_str(&k), HeaderValue::from_str(&v))
                    {
                        ws_cfg = match ws_cfg.set_header(name, val) {
                            Ok(next_cfg) => next_cfg,
                            Err(err) => {
                                let _ = open_tx.send(Err(err.to_string()));
                                return;
                            }
                        };
                    }
                }
                let shared_cfg = SharedCfg::new("CORDIS-PROXY-WS").add(ws_cfg).build();
                let client = WsClient::new(&target_url_str, shared_cfg);
                let conn = match client.connect().await {
                    Ok(c) => c.seal(),
                    Err(err) => {
                        let _ = open_tx.send(Err(err.to_string()));
                        return;
                    }
                };

                let sink = conn.sink();
                let rx = conn.receiver();
                let (out_tx, mut out_rx) = mpsc::unbounded_channel::<UpstreamOutCmd>();
                let (in_tx, in_rx) = mpsc::unbounded_channel::<UpstreamInEvent>();

                if open_tx
                    .send(Ok(UpstreamWsChannels { out_tx, in_rx }))
                    .is_err()
                {
                    return;
                }

                // Writer task: downstream -> upstream
                let writer_sink = sink.clone();
                ntex::rt::spawn(async move {
                    while let Some(cmd) = out_rx.recv().await {
                        match cmd {
                            UpstreamOutCmd::Text(t) => {
                                if writer_sink.send(Message::Text(t.into())).await.is_err() {
                                    break;
                                }
                            }
                            UpstreamOutCmd::Binary(b) => {
                                if writer_sink
                                    .send(Message::Binary(NtexBytes::from(b)))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            UpstreamOutCmd::Close(code, reason) => {
                                let _ = writer_sink
                                    .send(Message::Close(Some(CloseReason {
                                        code: CloseCode::from(code),
                                        description: if reason.is_empty() {
                                            None
                                        } else {
                                            Some(reason)
                                        },
                                    })))
                                    .await;
                                break;
                            }
                        }
                    }
                });

                // Reader loop: upstream -> downstream
                while let Some(frame_res) = rx.recv().await {
                    match frame_res {
                        Ok(Frame::Text(b)) => {
                            let text = String::from_utf8_lossy(&b).into_owned();
                            if in_tx.send(UpstreamInEvent::Text(text)).is_err() {
                                break;
                            }
                        }
                        Ok(Frame::Binary(b)) => {
                            if in_tx.send(UpstreamInEvent::Binary(b.to_vec())).is_err() {
                                break;
                            }
                        }
                        Ok(Frame::Close(reason)) => {
                            let (code, desc) = match reason {
                                Some(r) => (u16::from(r.code), r.description.unwrap_or_default()),
                                None => (1000, String::new()),
                            };
                            let _ = in_tx.send(UpstreamInEvent::Close(code, desc));
                            break;
                        }
                        Ok(Frame::Ping(_) | Frame::Pong(_) | Frame::Continuation(_)) => {}
                        Err(_) => {
                            let _ = in_tx.send(UpstreamInEvent::Error);
                            break;
                        }
                    }
                }
            });

            let open_res = match ws_timeout_ms {
                Some(ms) if ms > 0 => {
                    match tokio::time::timeout(Duration::from_millis(ms), open_rx).await {
                        Ok(res) => res,
                        Err(_) => {
                            return Ok(Some(
                                HttpResponseData::empty(504).with_status_text("Gateway Timeout"),
                            ));
                        }
                    }
                }
                _ => open_rx.await,
            };

            let channels = match open_res {
                Ok(Ok(ch)) => ch,
                _ => {
                    return Ok(Some(
                        HttpResponseData::empty(502).with_status_text("Bad Gateway"),
                    ));
                }
            };

            let downstream = accept().await?;
            let out_tx_msg = channels.out_tx.clone();
            downstream.on_message(move |msg| match msg {
                WsMessage::Text(t) => {
                    let _ = out_tx_msg.send(UpstreamOutCmd::Text(t));
                }
                WsMessage::Binary(b) => {
                    let _ = out_tx_msg.send(UpstreamOutCmd::Binary(b));
                }
            });

            let out_tx_close = channels.out_tx;
            downstream.on_close(move |code, reason| {
                let safe_code = sanitize_ws_close_code(code.unwrap_or(1000));
                let _ = out_tx_close.send(UpstreamOutCmd::Close(safe_code, reason));
            });

            let mut in_rx = channels.in_rx;
            let ds_reader = downstream.clone();
            ntex::rt::spawn(async move {
                while let Some(ev) = in_rx.recv().await {
                    match ev {
                        UpstreamInEvent::Text(t) => ds_reader.send_text(t),
                        UpstreamInEvent::Binary(b) => ds_reader.send_binary(b),
                        UpstreamInEvent::Close(code, reason) => {
                            let safe_code = sanitize_ws_close_code(code);
                            ds_reader.close(
                                Some(safe_code),
                                if reason.is_empty() {
                                    None
                                } else {
                                    Some(reason)
                                },
                            );
                            break;
                        }
                        UpstreamInEvent::Error => {
                            ds_reader.close(Some(1011), Some("upstream error".to_owned()));
                            break;
                        }
                    }
                }
            });

            Ok(None)
        })
    });

    let ws_route = server
        .ws(ctx, "{/*path}", Some(ws_handler), RouteOptions::new())
        .map_err(|e| ProxyError::Server(e.to_string()))?;

    Ok(ProxyHandle {
        policy: policy_cell,
        http_route,
        ws_route,
    })
}

enum UpstreamOutCmd {
    Text(String),
    Binary(Vec<u8>),
    Close(u16, String),
}

enum UpstreamInEvent {
    Text(String),
    Binary(Vec<u8>),
    Close(u16, String),
    Error,
}

struct UpstreamWsChannels {
    out_tx: mpsc::UnboundedSender<UpstreamOutCmd>,
    in_rx: mpsc::UnboundedReceiver<UpstreamInEvent>,
}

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
