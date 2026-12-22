use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::lock::lock;
use ntex::connect::rustls::TlsConnector as RustlsTlsConnector;
use ntex::connect::{Connect, ConnectError};
use ntex::http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use ntex::io::{Base, Io};
use ntex::service::Service;
use ntex::time::Millis;
pub use ntex::ws::Item as WsContinuationItem;
use ntex::ws::{
    CloseCode, CloseReason, Frame, Message, WsClient, WsClientConfig, WsConnection, WsSink,
    error::{ProtocolError, WsClientError, WsError},
};
use ntex::{Error as NtexError, SharedCfg};
use rustls::ClientConfig as RustlsClientConfig;
use tokio::sync::{Notify, mpsc, oneshot};
use url::Url;

use crate::config::HttpProxyScope;
use crate::error::{HttpError, HttpErrorCode};
use crate::events::{WebSocketInit, WsHandleBackend, WsMessage, WsOpenInfo, WsReadyFuture};
use crate::proxy_pool::LruProxyPool;
use crate::ssrf::SsrfDnsCache;

use super::pool::{
    CachedProxyClient, DEFAULT_CONNECT_TIMEOUT_MS, DirectConnector, PinnedTarget,
    SSRF_BLOCKED_PREFIX, build_cached_proxy_client, build_proxy_connector, millis_from_u64,
    validate_request_headers,
};

const WS_INCOMING_CHANNEL_CAPACITY: usize = 64;
const WS_OUTGOING_CHANNEL_CAPACITY: usize = 64;
const WS_CLOSE_HANDSHAKE_TIMEOUT_MS: u64 = 250;
const MAX_WS_CONTINUATION_BYTES: usize = 16 * 1024 * 1024;

pub(super) enum WsOutCmd {
    Send(WsMessage),
    Close(u16, String),
}

pub(super) struct NtexWsState {
    pub(super) closed: AtomicBool,
    pub(super) close_info: Mutex<Option<(u16, String)>>,
    pub(super) close_notify: Notify,
    ready_result: Mutex<Option<Result<WsOpenInfo, HttpError>>>,
    ready_notify: Notify,
}

impl NtexWsState {
    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub(super) fn close_info(&self) -> Option<(u16, String)> {
        lock(&self.close_info).clone()
    }

    pub(super) fn set_ready(&self, result: Result<WsOpenInfo, HttpError>) {
        let mut guard = lock(&self.ready_result);
        if guard.is_none() {
            *guard = Some(result);
            drop(guard);
            self.ready_notify.notify_waiters();
        }
    }
}

struct NtexWsHandle {
    state: Arc<NtexWsState>,
    cmd_tx: mpsc::Sender<WsOutCmd>,
    in_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Result<WsMessage, HttpError>>>>,
}

pub(super) type WsSessionPair = (
    Arc<dyn WsHandleBackend>,
    Arc<NtexWsState>,
    mpsc::Sender<Result<WsMessage, HttpError>>,
    mpsc::Receiver<WsOutCmd>,
);

pub(super) fn open_ws_channel_pair(channel_capacity: Option<usize>) -> WsSessionPair {
    let out_cap = channel_capacity
        .filter(|&c| c > 0)
        .unwrap_or(WS_OUTGOING_CHANNEL_CAPACITY);
    let in_cap = channel_capacity
        .filter(|&c| c > 0)
        .unwrap_or(WS_INCOMING_CHANNEL_CAPACITY);
    let (cmd_tx, cmd_rx) = mpsc::channel(out_cap);
    let (in_tx, in_rx) = mpsc::channel(in_cap);
    let state = Arc::new(NtexWsState {
        closed: AtomicBool::new(false),
        close_info: Mutex::new(None),
        close_notify: Notify::new(),
        ready_result: Mutex::new(None),
        ready_notify: Notify::new(),
    });
    let handle: Arc<dyn WsHandleBackend> = Arc::new(NtexWsHandle {
        state: Arc::clone(&state),
        cmd_tx,
        in_rx: Arc::new(tokio::sync::Mutex::new(in_rx)),
    });
    (handle, state, in_tx, cmd_rx)
}

impl WsHandleBackend for NtexWsHandle {
    fn send(&self, msg: WsMessage) -> Result<(), HttpError> {
        if self.state.is_closed() {
            return Err(HttpError::config_error("WebSocket is closed"));
        }
        match self.cmd_tx.try_send(WsOutCmd::Send(msg)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(HttpError::new(
                "WebSocket send queue is full",
                Some(HttpErrorCode::NetworkError),
                None,
                None,
                None,
                None,
                None,
            )),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(HttpError::config_error("WebSocket is closed"))
            }
        }
    }

    fn close(&self, code: u16, reason: &str) {
        if !self.state.closed.swap(true, Ordering::SeqCst) {
            let reason_owned = reason.to_owned();
            *lock(&self.state.close_info) = Some((code, reason_owned.clone()));
            if let Err(mpsc::error::TrySendError::Full(_)) =
                self.cmd_tx.try_send(WsOutCmd::Close(code, reason_owned))
            {
                self.state.close_notify.notify_one();
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.state.is_closed()
    }

    fn close_info(&self) -> Option<(u16, String)> {
        self.state.close_info()
    }

    fn recv_box(
        &self,
    ) -> Pin<Box<dyn Future<Output = Option<Result<WsMessage, HttpError>>> + Send>> {
        let rx = Arc::clone(&self.in_rx);
        Box::pin(async move { rx.lock().await.recv().await })
    }

    fn ready_box(&self) -> WsReadyFuture {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            loop {
                let notified = state.ready_notify.notified();
                if let Some(res) = lock(&state.ready_result).clone() {
                    return res;
                }
                if state.is_closed() {
                    return Err(HttpError::config_error("WebSocket closed before handshake"));
                }
                notified.await;
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContinuationKind {
    Text,
    Binary,
}

/// Bounded reassembler for RFC 6455 `Frame::Continuation` sequences.
pub struct WsContinuationReassembler {
    max_bytes: usize,
    active: Option<(ContinuationKind, Vec<u8>)>,
}

impl WsContinuationReassembler {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            active: None,
        }
    }

    pub fn push(&mut self, item: WsContinuationItem) -> Result<Option<WsMessage>, String> {
        let max_bytes = self.max_bytes;
        match item {
            WsContinuationItem::FirstText(b) => self.start(ContinuationKind::Text, "FirstText", &b),
            WsContinuationItem::FirstBinary(b) => {
                self.start(ContinuationKind::Binary, "FirstBinary", &b)
            }
            WsContinuationItem::Continue(b) => {
                let Some((_, ref mut buf)) = self.active else {
                    return Err("unexpected WebSocket continuation frame".to_owned());
                };
                if buf.len().checked_add(b.len()).is_none_or(|n| n > max_bytes) {
                    self.active = None;
                    return Err(format!(
                        "WebSocket fragmented message exceeds maximum size of {max_bytes} bytes"
                    ));
                }
                buf.extend_from_slice(&b);
                Ok(None)
            }
            WsContinuationItem::Last(b) => {
                let Some((kind, mut buf)) = self.active.take() else {
                    return Err("unexpected WebSocket final continuation frame".to_owned());
                };
                if buf.len().checked_add(b.len()).is_none_or(|n| n > max_bytes) {
                    return Err(format!(
                        "WebSocket fragmented message exceeds maximum size of {max_bytes} bytes"
                    ));
                }
                buf.extend_from_slice(&b);
                match kind {
                    ContinuationKind::Text => String::from_utf8(buf)
                        .map(|t| Some(WsMessage::Text(t)))
                        .map_err(|_| {
                            "invalid UTF-8 in fragmented WebSocket text message".to_owned()
                        }),
                    ContinuationKind::Binary => Ok(Some(WsMessage::Binary(buf))),
                }
            }
        }
    }

    fn start(
        &mut self,
        kind: ContinuationKind,
        label: &str,
        b: &[u8],
    ) -> Result<Option<WsMessage>, String> {
        if self.active.is_some() {
            self.active = None;
            return Err(format!(
                "unexpected WebSocket {label} while continuation is in progress"
            ));
        }
        if b.len() > self.max_bytes {
            return Err(format!(
                "WebSocket fragmented message exceeds maximum size of {} bytes",
                self.max_bytes
            ));
        }
        self.active = Some((kind, b.to_vec()));
        Ok(None)
    }
}

fn make_close_msg(code: u16, reason: String) -> Message {
    Message::Close(Some(CloseReason {
        code: CloseCode::from(code),
        description: (!reason.is_empty()).then_some(reason),
    }))
}

fn map_ws_err(e: NtexError<WsClientError>, url: &str, ws_timeout_ms: Option<u64>) -> HttpError {
    if let WsClientError::Connect(ConnectError::Io(io_err))
    | WsClientError::Disconnected(Some(io_err)) = &*e
        && io_err.kind() == io::ErrorKind::PermissionDenied
    {
        let io_msg = io_err.to_string();
        if io_msg.contains(SSRF_BLOCKED_PREFIX) {
            return HttpError::config_error(io_msg);
        }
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
    let is_timeout = matches!(&*e, WsClientError::Timeout)
        || matches!(
            &*e,
            WsClientError::Connect(ConnectError::Io(io_err))
                | WsClientError::Disconnected(Some(io_err))
                if io_err.kind() == io::ErrorKind::TimedOut
        );
    if is_timeout {
        HttpError::timeout(
            "GET",
            url,
            ws_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
        )
    } else {
        HttpError::network("GET", url, Some(Arc::new(io::Error::other(msg))))
    }
}

async fn connect_ws_with<C>(
    url: &str,
    shared_cfg: SharedCfg,
    connector: C,
    is_tls: bool,
    ws_tls: &Arc<RustlsClientConfig>,
    ws_timeout_ms: Option<u64>,
) -> Result<WsConnection<ntex::io::Sealed>, HttpError>
where
    C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>>
        + 'static,
{
    let run = async {
        if is_tls {
            let tls = RustlsTlsConnector::from(Arc::clone(ws_tls)).connector(connector);
            WsClient::new(url, shared_cfg)
                .connector(tls)
                .connect()
                .await
                .map(|c| c.seal())
        } else {
            WsClient::new(url, shared_cfg)
                .connector(connector)
                .connect()
                .await
                .map(|c| c.seal())
        }
    };
    match ws_timeout_ms {
        Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), run).await {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(e)) => Err(map_ws_err(e, url, ws_timeout_ms)),
            Err(_) => Err(HttpError::timeout("GET", url, ms)),
        },
        None => run.await.map_err(|e| map_ws_err(e, url, ws_timeout_ms)),
    }
}

async fn fail_pre_handshake(
    state: &NtexWsState,
    in_tx: &mpsc::Sender<Result<WsMessage, HttpError>>,
    err: HttpError,
) {
    state.closed.store(true, Ordering::SeqCst);
    state.set_ready(Err(err.clone()));
    let _ = in_tx.send(Err(err)).await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_websocket(
    pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
    guarded_pool: &Rc<RefCell<LruProxyPool<CachedProxyClient>>>,
    http_tls: &Arc<RustlsClientConfig>,
    ws_tls: &Arc<RustlsClientConfig>,
    tls_digest: Option<[u8; 32]>,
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
        fail_pre_handshake(&state, &in_tx, err).await;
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
        let Ok(name) = HeaderName::from_str(k) else {
            fail_pre_handshake(
                &state,
                &in_tx,
                HttpError::config_error("invalid HTTP header name"),
            )
            .await;
            return;
        };
        let Ok(val) = HeaderValue::from_str(&joined) else {
            fail_pre_handshake(
                &state,
                &in_tx,
                HttpError::config_error("invalid HTTP header value"),
            )
            .await;
            return;
        };
        match ws_cfg.set_header(name, val) {
            Ok(next) => ws_cfg = next,
            Err(e) => {
                fail_pre_handshake(&state, &in_tx, HttpError::config_error(e.to_string())).await;
                return;
            }
        }
    }
    if !init.protocols.is_empty() {
        match ws_cfg.set_protocols(init.protocols.iter().map(String::as_str)) {
            Ok(next) => ws_cfg = next,
            Err(e) => {
                fail_pre_handshake(&state, &in_tx, HttpError::config_error(e.to_string())).await;
                return;
            }
        }
    }

    let shared_cfg = SharedCfg::new("CORDIS-WS").add(ws_cfg).build();
    let ws_timeout_ms = init.timeout.filter(|&ms| ms > 0);
    let is_tls = matches!(url.scheme(), "wss" | "https");
    let pinned_target = init.pinned_addrs.as_ref().and_then(|addrs| {
        Some(PinnedTarget::new(
            url.host_str()?,
            url.port_or_known_default()?,
            addrs.clone(),
        ))
    });

    let connect_result = if let Some(ref proxy) = init.proxy {
        let connector_res = if pinned_target.is_some() || init.pinned_addrs.is_some() {
            build_proxy_connector(
                proxy,
                init.timeout,
                pinned_target,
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
            target_pool
                .borrow_mut()
                .get_or_insert_with_tls(
                    proxy,
                    scope.as_ref(),
                    tls_digest,
                    || {
                        build_cached_proxy_client(
                            proxy,
                            http_tls,
                            init.block_private_ips,
                            init.block_private_ips.then_some(dns_cache),
                        )
                    },
                    |evicted| evicted.close(),
                )
                .map(|entry| {
                    entry
                        .connector
                        .clone()
                        .with_connect_timeout_ms(init.timeout)
                })
        };
        match connector_res {
            Ok(c) => {
                connect_ws_with(url.as_str(), shared_cfg, c, is_tls, ws_tls, ws_timeout_ms).await
            }
            Err(e) => Err(e),
        }
    } else {
        let direct = DirectConnector {
            connect_timeout_ms: init.timeout,
            pinned_target,
            block_private_ips: init.block_private_ips,
            allow_loopback: false,
            dns_cache: Some(dns_cache.clone()),
        };
        connect_ws_with(
            url.as_str(),
            shared_cfg,
            direct,
            is_tls,
            ws_tls,
            ws_timeout_ms,
        )
        .await
    };

    let conn = match connect_result {
        Ok(c) => c,
        Err(err) => {
            fail_pre_handshake(&state, &in_tx, err).await;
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
            let _ = sink.send(make_close_msg(code, reason)).await;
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
    let sink_out = sink.clone();
    let state_out = Arc::clone(&state);
    ntex::rt::spawn(async move {
        let mut close_tx = Some(close_tx);
        loop {
            tokio::select! {
                _ = state_out.close_notify.notified() => {
                    let (code, reason) = state_out.close_info().unwrap_or_else(|| (1000, String::new()));
                    let _ = sink_out.send(make_close_msg(code, reason)).await;
                    if let Some(tx) = close_tx.take() { let _ = tx.send(()); }
                    break;
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    match cmd {
                        WsOutCmd::Send(msg) => {
                            let wire = match msg {
                                WsMessage::Text(t) => Message::Text(t.into()),
                                WsMessage::Binary(b) => Message::Binary(ntex::util::Bytes::from(b)),
                                WsMessage::Ping(b) => Message::Ping(ntex::util::Bytes::from(b)),
                                WsMessage::Pong(b) => Message::Pong(ntex::util::Bytes::from(b)),
                                WsMessage::Close { code, reason } => make_close_msg(code, reason),
                            };
                            if sink_out.send(wire).await.is_err() { break; }
                        }
                        WsOutCmd::Close(code, reason) => {
                            let _ = sink_out.send(make_close_msg(code, reason)).await;
                            if let Some(tx) = close_tx.take() { let _ = tx.send(()); }
                            break;
                        }
                    }
                }
            }
        }
    });

    let mut close_rx = Some(close_rx);
    let mut close_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut reassembler = WsContinuationReassembler::new(effective_max_payload);

    state.set_ready(Ok(WsOpenInfo {
        protocol: negotiated_protocol,
    }));

    let send_protocol_err = async |close: Option<(u16, &str)>, err_msg: String| {
        if let Some((code, reason)) = close {
            if !state.closed.swap(true, Ordering::SeqCst) {
                *lock(&state.close_info) = Some((code, reason.to_owned()));
            }
            let _ = sink.send(make_close_msg(code, reason.to_owned())).await;
        } else {
            state.closed.store(true, Ordering::SeqCst);
        }
        sink.io().close();
        let _ = in_tx
            .send(Err(HttpError::network(
                "GET",
                url.as_str(),
                Some(Arc::new(io::Error::new(
                    io::ErrorKind::InvalidData,
                    err_msg,
                ))),
            )))
            .await;
    };

    loop {
        let next_item = if let Some(deadline) = close_deadline.as_mut() {
            tokio::select! {
                item = rx.recv() => item,
                _ = deadline.as_mut() => { sink.io().close(); break; }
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
                    break;
                }
                _ = in_tx.closed(), if !state.is_closed() => break,
            }
        } else {
            tokio::select! {
                item = rx.recv() => item,
                _ = in_tx.closed(), if !state.is_closed() => break,
            }
        };

        let Some(item) = next_item else { break };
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
                    send_protocol_err(Some((1007, reason)), reason.to_owned()).await;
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
                    let close = msg
                        .contains("exceeds maximum size")
                        .then_some((1009, "Message too big"));
                    send_protocol_err(close, msg).await;
                    break;
                }
            },
            Err(WsError::Protocol(ProtocolError::Overflow)) => {
                send_protocol_err(
                    Some((1009, "Message too big")),
                    "Message too big".to_owned(),
                )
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
