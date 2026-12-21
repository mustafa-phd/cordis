use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use cordis_core::lock::lock;
use ntex::connect::ConnectError;
use ntex::connect::rustls::TlsConnector as RustlsTlsConnector;
use ntex::http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use ntex::time::Millis;
use ntex::ws::{
    CloseCode, CloseReason, Frame, Message, WsClient, WsClientConfig, WsSink,
    error::{ProtocolError, WsError},
};
use ntex::{Error as NtexError, SharedCfg};
use rustls::ClientConfig as RustlsClientConfig;
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::config::HttpProxyScope;
use crate::error::HttpError;
use crate::events::{WebSocketInit, WsMessage, WsOpenInfo};
use crate::proxy_pool::LruProxyPool;
use crate::socks::ConnectTimeoutRegistry;
use crate::ssrf::SsrfDnsCache;

use super::connector::{
    CachedProxyClient, DEFAULT_CONNECT_TIMEOUT_MS, DirectConnector, PinnedAddrRegistry,
    SSRF_BLOCKED_PREFIX, build_cached_proxy_client, build_proxy_connector, millis_from_u64,
    validate_request_headers,
};
use super::ws_handle::{NtexWsState, WsContinuationReassembler, WsOutCmd};

const WS_CLOSE_HANDSHAKE_TIMEOUT_MS: u64 = 250;
const MAX_WS_CONTINUATION_BYTES: usize = 16 * 1024 * 1024;

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_websocket(
    pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
    guarded_pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
    connect_timeouts: &ConnectTimeoutRegistry,
    http_tls: &Arc<RustlsClientConfig>,
    ws_tls: &Arc<RustlsClientConfig>,
    dns_cache: &SsrfDnsCache,
    url: Url,
    init: WebSocketInit,
    scope: Option<HttpProxyScope>,
    state: Arc<NtexWsState>,
    in_tx: mpsc::Sender<Result<WsMessage, HttpError>>,
    mut cmd_rx: mpsc::Receiver<WsOutCmd>,
) {
    if in_tx.is_closed() && !state.is_closed() {
        state.closed.store(true, Ordering::SeqCst);
        state.set_ready(Err(HttpError::config_error(
            "WebSocket dropped before handshake",
        )));
        return;
    }
    if let Err(err) = validate_request_headers(&init.headers) {
        state.closed.store(true, Ordering::SeqCst);
        state.set_ready(Err(err.clone()));
        let _ = in_tx.send(Err(err)).await;
        return;
    }

    let effective_max_payload = match init.max_payload {
        Some(0) => usize::MAX,
        Some(limit) => limit,
        None => MAX_WS_CONTINUATION_BYTES,
    };
    let mut ws_cfg = WsClientConfig::new()
        .set_max_frame_size(effective_max_payload)
        .set_max_message_size(effective_max_payload)
        .set_close_timeout(millis_from_u64(WS_CLOSE_HANDSHAKE_TIMEOUT_MS));
    if init.timeout.is_some() {
        // Let `tokio::time::timeout` (and `connect_timeouts` for proxy handshakes)
        // be the single authoritative timeout when caller specifies `init.timeout`.
        ws_cfg = ws_cfg.set_handshake_timeout(Millis::ZERO);
    }
    for (k, values) in init.headers.iter_grouped() {
        let joined = if values.len() == 1 {
            values[0].clone()
        } else if k.eq_ignore_ascii_case("cookie") {
            values.join("; ")
        } else {
            values.join(", ")
        };
        let name = match HeaderName::from_str(k) {
            Ok(n) => n,
            Err(_) => {
                let err = HttpError::config_error("invalid HTTP header name");
                state.closed.store(true, Ordering::SeqCst);
                state.set_ready(Err(err.clone()));
                let _ = in_tx.send(Err(err)).await;
                return;
            }
        };
        let val = match HeaderValue::from_str(&joined) {
            Ok(v) => v,
            Err(_) => {
                let err = HttpError::config_error("invalid HTTP header value");
                state.closed.store(true, Ordering::SeqCst);
                state.set_ready(Err(err.clone()));
                let _ = in_tx.send(Err(err)).await;
                return;
            }
        };
        match ws_cfg.set_header(name, val) {
            Ok(next_cfg) => ws_cfg = next_cfg,
            Err(err) => {
                let http_err = HttpError::config_error(err.to_string());
                state.closed.store(true, Ordering::SeqCst);
                state.set_ready(Err(http_err.clone()));
                let _ = in_tx.send(Err(http_err)).await;
                return;
            }
        }
    }
    if !init.protocols.is_empty() {
        match ws_cfg.set_protocols(init.protocols.iter().map(String::as_str)) {
            Ok(next_cfg) => ws_cfg = next_cfg,
            Err(err) => {
                let http_err = HttpError::config_error(err.to_string());
                state.closed.store(true, Ordering::SeqCst);
                state.set_ready(Err(http_err.clone()));
                let _ = in_tx.send(Err(http_err)).await;
                return;
            }
        }
    }

    let shared_cfg = SharedCfg::new("CORDIS-WS").add(ws_cfg).build();
    let ws_timeout_ms = init.timeout.filter(|&ms| ms > 0);
    let _connect_timeout_guard = init.timeout.and_then(|ms| {
        let host = url.host_str()?;
        let port = url.port_or_known_default()?;
        Some(connect_timeouts.register(host, port, ms))
    });

    let map_ws_err = |e: NtexError<ntex::ws::error::WsClientError>| -> HttpError {
        let ssrf_io = match &*e {
            ntex::ws::error::WsClientError::Connect(ConnectError::Io(io_err))
            | ntex::ws::error::WsClientError::Disconnected(Some(io_err))
                if io_err.kind() == io::ErrorKind::PermissionDenied =>
            {
                let io_msg = io_err.to_string();
                io_msg.contains(SSRF_BLOCKED_PREFIX).then_some(io_msg)
            }
            _ => None,
        };
        if let Some(ssrf_msg) = ssrf_io {
            return HttpError::config_error(ssrf_msg);
        }
        let msg = e.to_string();
        if msg.contains(SSRF_BLOCKED_PREFIX) {
            return HttpError::config_error(msg);
        }
        let mut src = std::error::Error::source(&*e);
        while let Some(cause) = src {
            let cause_msg = cause.to_string();
            if cause_msg.contains(SSRF_BLOCKED_PREFIX) {
                return HttpError::config_error(cause_msg);
            }
            src = cause.source();
        }
        let is_timeout = matches!(&*e, ntex::ws::error::WsClientError::Timeout)
            || matches!(
                &*e,
                ntex::ws::error::WsClientError::Connect(ConnectError::Io(io_err))
                    if io_err.kind() == io::ErrorKind::TimedOut
            )
            || matches!(
                &*e,
                ntex::ws::error::WsClientError::Disconnected(Some(io_err))
                    if io_err.kind() == io::ErrorKind::TimedOut
            );
        if is_timeout {
            HttpError::timeout(
                "GET",
                url.as_str(),
                ws_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
            )
        } else {
            HttpError::network("GET", url.as_str(), Some(Arc::new(io::Error::other(msg))))
        }
    };

    let is_tls = matches!(url.scheme(), "wss" | "https");
    let connect_result = if let Some(ref proxy) = init.proxy {
        let mut _pinned_addr_guard = None;
        let connector_res = if let Some(ref addrs) = init.pinned_addrs {
            let pinned_registry = PinnedAddrRegistry::new();
            if let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) {
                _pinned_addr_guard = Some(pinned_registry.register(host, port, addrs.clone()));
            }
            build_proxy_connector(
                proxy,
                connect_timeouts,
                Some(pinned_registry),
                init.block_private_ips,
                false,
                Some(dns_cache),
            )
        } else {
            let target_pool = if init.block_private_ips {
                guarded_pool
            } else {
                pool
            };
            let mut p = target_pool.borrow_mut();
            p.get_or_insert_with(
                proxy,
                scope.as_ref(),
                || {
                    build_cached_proxy_client(
                        proxy,
                        connect_timeouts,
                        http_tls,
                        init.block_private_ips,
                        init.block_private_ips.then_some(dns_cache),
                    )
                },
                |evicted| evicted.close(),
            )
            .map(|entry| entry.connector.clone())
        };
        match connector_res {
            Ok(connector) => {
                if is_tls {
                    let tls_connector =
                        RustlsTlsConnector::from(Arc::clone(ws_tls)).connector(connector);
                    let client = WsClient::new(url.as_str(), shared_cfg).connector(tls_connector);
                    let fut = client.connect();
                    match ws_timeout_ms {
                        Some(ms) => {
                            match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                                Ok(Ok(conn)) => Ok(conn.seal()),
                                Ok(Err(e)) => Err(map_ws_err(e)),
                                Err(_) => Err(HttpError::timeout("GET", url.as_str(), ms)),
                            }
                        }
                        None => fut.await.map(|conn| conn.seal()).map_err(map_ws_err),
                    }
                } else {
                    let client = WsClient::new(url.as_str(), shared_cfg).connector(connector);
                    let fut = client.connect();
                    match ws_timeout_ms {
                        Some(ms) => {
                            match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                                Ok(Ok(conn)) => Ok(conn.seal()),
                                Ok(Err(e)) => Err(map_ws_err(e)),
                                Err(_) => Err(HttpError::timeout("GET", url.as_str(), ms)),
                            }
                        }
                        None => fut.await.map(|conn| conn.seal()).map_err(map_ws_err),
                    }
                }
            }
            Err(err) => Err(err),
        }
    } else {
        let pinned_registry = PinnedAddrRegistry::new();
        let _pinned_addr_guard = init.pinned_addrs.as_ref().and_then(|addrs| {
            let host = url.host_str()?;
            let port = url.port_or_known_default()?;
            Some(pinned_registry.register(host, port, addrs.clone()))
        });
        let direct = DirectConnector {
            connect_timeouts: connect_timeouts.clone(),
            pinned_addrs: pinned_registry,
            block_private_ips: init.block_private_ips,
            allow_loopback: false,
            dns_cache: Some(dns_cache.clone()),
        };
        if is_tls {
            let tls_connector = RustlsTlsConnector::from(Arc::clone(ws_tls)).connector(direct);
            let client = WsClient::new(url.as_str(), shared_cfg).connector(tls_connector);
            let fut = client.connect();
            match ws_timeout_ms {
                Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                    Ok(Ok(conn)) => Ok(conn.seal()),
                    Ok(Err(e)) => Err(map_ws_err(e)),
                    Err(_) => Err(HttpError::timeout("GET", url.as_str(), ms)),
                },
                None => fut.await.map(|conn| conn.seal()).map_err(map_ws_err),
            }
        } else {
            let client = WsClient::new(url.as_str(), shared_cfg).connector(direct);
            let fut = client.connect();
            match ws_timeout_ms {
                Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                    Ok(Ok(conn)) => Ok(conn.seal()),
                    Ok(Err(e)) => Err(map_ws_err(e)),
                    Err(_) => Err(HttpError::timeout("GET", url.as_str(), ms)),
                },
                None => fut.await.map(|conn| conn.seal()).map_err(map_ws_err),
            }
        }
    };

    let conn = match connect_result {
        Ok(c) => c,
        Err(err) => {
            state.closed.store(true, Ordering::SeqCst);
            state.set_ready(Err(err.clone()));
            let _ = in_tx.send(Err(err)).await;
            return;
        }
    };

    let negotiated_protocol = conn
        .response()
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let sink: WsSink = conn.sink();
    let rx = conn.receiver();

    if state.is_closed() {
        if let Some((code, reason)) = state.close_info() {
            let _ = sink
                .send(Message::Close(Some(CloseReason {
                    code: CloseCode::from(code),
                    description: if reason.is_empty() {
                        None
                    } else {
                        Some(reason)
                    },
                })))
                .await;
        }
        sink.io().close();
        state.set_ready(Err(HttpError::config_error(
            "WebSocket closed before handshake",
        )));
        return;
    }
    if in_tx.is_closed() {
        sink.io().close();
        state.closed.store(true, Ordering::SeqCst);
        state.set_ready(Err(HttpError::config_error(
            "WebSocket dropped before handshake",
        )));
        return;
    }

    let (close_tx, close_rx) = oneshot::channel::<()>();

    // Spawn outgoing command writer.
    let sink_out = sink.clone();
    let state_out = Arc::clone(&state);
    ntex::rt::spawn(async move {
        let mut close_tx = Some(close_tx);
        let close_message = |code: u16, reason: String| {
            Message::Close(Some(CloseReason {
                code: CloseCode::from(code),
                description: if reason.is_empty() {
                    None
                } else {
                    Some(reason)
                },
            }))
        };
        loop {
            tokio::select! {
                _ = state_out.close_notify.notified() => {
                    let (code, reason) = state_out
                        .close_info()
                        .unwrap_or_else(|| (1000, String::new()));
                    let _ = sink_out.send(close_message(code, reason)).await;
                    if let Some(tx) = close_tx.take() {
                        let _ = tx.send(());
                    }
                    break;
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        // All `ClientWebSocket` handles dropped without explicit close;
                        // dropping `close_tx` signals the reader loop to tear down.
                        break;
                    };
                    match cmd {
                        WsOutCmd::Send(msg) => {
                            let wire = match msg {
                                WsMessage::Text(t) => Message::Text(t.into()),
                                WsMessage::Binary(b) => Message::Binary(ntex::util::Bytes::from(b)),
                                WsMessage::Ping(b) => Message::Ping(ntex::util::Bytes::from(b)),
                                WsMessage::Pong(b) => Message::Pong(ntex::util::Bytes::from(b)),
                                WsMessage::Close { code, reason } => close_message(code, reason),
                            };
                            if sink_out.send(wire).await.is_err() {
                                break;
                            }
                        }
                        WsOutCmd::Close(code, reason) => {
                            let _ = sink_out.send(close_message(code, reason)).await;
                            if let Some(tx) = close_tx.take() {
                                let _ = tx.send(());
                            }
                            break;
                        }
                    }
                }
            }
        }
    });

    // Pump incoming frames to `in_tx`, coordinating close teardown via `close_rx` and
    // drop cancellation via `in_tx.closed()`, and reassembling `Frame::Continuation`
    // sequences up to `MAX_WS_CONTINUATION_BYTES`.
    let mut close_rx = Some(close_rx);
    let mut close_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut reassembler = WsContinuationReassembler::new(effective_max_payload);

    // Signal ready only after pre-handshake close guards and writer setup complete,
    // with no `.await` before entering the reader loop, so immediate post-ready
    // `close()` calls always go through the normal close handshake.
    state.set_ready(Ok(WsOpenInfo {
        protocol: negotiated_protocol,
    }));

    loop {
        let next_item = if let Some(deadline) = close_deadline.as_mut() {
            tokio::select! {
                item = rx.recv() => item,
                _ = deadline.as_mut() => {
                    sink.io().close();
                    break;
                }
            }
        } else if let Some(rx_close) = close_rx.as_mut() {
            tokio::select! {
                item = rx.recv() => item,
                res = rx_close => {
                    close_rx = None;
                    if res.is_ok() {
                        close_deadline = Some(Box::pin(tokio::time::sleep(
                            Duration::from_millis(WS_CLOSE_HANDSHAKE_TIMEOUT_MS),
                        )));
                        continue;
                    }
                    // Writer exited without sending an explicit close frame (e.g. handles dropped).
                    break;
                }
                _ = in_tx.closed(), if !state.is_closed() => {
                    break;
                }
            }
        } else {
            tokio::select! {
                item = rx.recv() => item,
                _ = in_tx.closed(), if !state.is_closed() => {
                    break;
                }
            }
        };

        let Some(item) = next_item else {
            break;
        };

        match item {
            Ok(Frame::Text(b)) => match std::str::from_utf8(&b) {
                Ok(text) => {
                    if in_tx
                        .send(Ok(WsMessage::Text(text.to_owned())))
                        .await
                        .is_err()
                        && !state.is_closed()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let reason = "invalid UTF-8 in WebSocket text frame";
                    if !state.closed.swap(true, Ordering::SeqCst) {
                        *lock(&state.close_info) = Some((1007, reason.to_owned()));
                    }
                    let _ = sink
                        .send(Message::Close(Some(CloseReason {
                            code: CloseCode::from(1007),
                            description: Some(reason.to_owned()),
                        })))
                        .await;
                    sink.io().close();
                    let _ = in_tx
                        .send(Err(HttpError::network(
                            "GET",
                            url.as_str(),
                            Some(Arc::new(io::Error::new(io::ErrorKind::InvalidData, reason))),
                        )))
                        .await;
                    break;
                }
            },
            Ok(Frame::Binary(b)) => {
                if in_tx.send(Ok(WsMessage::Binary(b.to_vec()))).await.is_err()
                    && !state.is_closed()
                {
                    break;
                }
            }
            Ok(Frame::Ping(b)) => {
                // `WsConnection::receiver()` delegates to `WsConnection::start()`, which
                // automatically replies with a single matching `Message::Pong` via
                // `Codec::auto_reply()`. Forward `WsMessage::Ping` to callers without
                // sending a duplicate Pong.
                if in_tx.send(Ok(WsMessage::Ping(b.to_vec()))).await.is_err() && !state.is_closed()
                {
                    break;
                }
            }
            Ok(Frame::Pong(b)) => {
                if in_tx.send(Ok(WsMessage::Pong(b.to_vec()))).await.is_err() && !state.is_closed()
                {
                    break;
                }
            }
            Ok(Frame::Close(reason)) => {
                // `WsConnection::receiver()` already echoes a single `Message::Close`
                // (matching the peer's close code) when the peer initiates closing, and
                // suppresses the echo once this client has already sent a Close frame.
                let (code, desc) = match reason {
                    Some(r) => (u16::from(r.code), r.description.unwrap_or_default()),
                    None => (1000, String::new()),
                };
                if !state.closed.swap(true, Ordering::SeqCst) {
                    *lock(&state.close_info) = Some((code, desc.clone()));
                }
                let _ = in_tx
                    .send(Ok(WsMessage::Close { code, reason: desc }))
                    .await;
                break;
            }
            Ok(Frame::Continuation(cont)) => match reassembler.push(cont) {
                Ok(Some(msg)) => {
                    if in_tx.send(Ok(msg)).await.is_err() && !state.is_closed() {
                        break;
                    }
                }
                Ok(None) => {}
                Err(msg) => {
                    let is_size_limit = msg.contains("exceeds maximum size");
                    if is_size_limit {
                        if !state.closed.swap(true, Ordering::SeqCst) {
                            *lock(&state.close_info) = Some((1009, "Message too big".to_owned()));
                        }
                        let _ = sink
                            .send(Message::Close(Some(CloseReason {
                                code: CloseCode::Size,
                                description: Some("Message too big".to_owned()),
                            })))
                            .await;
                    } else {
                        state.closed.store(true, Ordering::SeqCst);
                    }
                    sink.io().close();
                    let _ = in_tx
                        .send(Err(HttpError::network(
                            "GET",
                            url.as_str(),
                            Some(Arc::new(io::Error::new(io::ErrorKind::InvalidData, msg))),
                        )))
                        .await;
                    break;
                }
            },
            Err(WsError::Protocol(ProtocolError::Overflow)) => {
                if !state.closed.swap(true, Ordering::SeqCst) {
                    *lock(&state.close_info) = Some((1009, "Message too big".to_owned()));
                }
                let _ = sink
                    .send(Message::Close(Some(CloseReason {
                        code: CloseCode::Size,
                        description: Some("Message too big".to_owned()),
                    })))
                    .await;
                sink.io().close();
                let _ = in_tx
                    .send(Err(HttpError::network(
                        "GET",
                        url.as_str(),
                        Some(Arc::new(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Message too big",
                        ))),
                    )))
                    .await;
                break;
            }
            Err(err) => {
                state.closed.store(true, Ordering::SeqCst);
                sink.io().close();
                let _ = in_tx
                    .send(Err(HttpError::network(
                        "GET",
                        url.as_str(),
                        Some(Arc::new(io::Error::other(err.to_string()))),
                    )))
                    .await;
                break;
            }
        }
    }
    sink.io().close();
    state.closed.store(true, Ordering::SeqCst);
}
