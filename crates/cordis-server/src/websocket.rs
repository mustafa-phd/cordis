//! Runtime-neutral [`ServerWebSocket`] handle backed by `ntex::ws` and
//! pre-accept WebSocket upgrade rejection writer with hop-by-hop header stripping,
//! matching `packages/server/core/src/websocket.ts` and `packages/server/core/src/node.ts`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ntex::http::body::BodySize;
use ntex::http::h1;
use ntex::http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use ntex::io::{DispatchItem, Dispatcher, IoBoxed, IoRef, Reason};
use ntex::service::{Ctx, Pipeline, Service};
use ntex::time::Seconds;
use ntex::util::Bytes as NtexBytes;
use ntex::web::{ws, HttpRequest};
use ntex::ws::{
    self as ntex_ws, error::ProtocolError, CloseCode, CloseReason, Codec as WsCodec, Frame, Item,
    Message,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot, Notify};

use crate::body::HttpResponseData;
use crate::error::{default_status_message, HttpError, ServerError};
use crate::protocol::{WsAcceptOptions, DEFAULT_WS_MAX_PAYLOAD};

static NEXT_WS_ID: AtomicU64 = AtomicU64::new(1);

const UPGRADE_HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

const RESERVED_WS_HANDSHAKE_HEADERS: &[&str] = &[
    "content-length",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "sec-websocket-key",
    "sec-websocket-protocol",
    "sec-websocket-version",
];

/// Runtime configuration for accepted WebSocket connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsConfig {
    /// Maximum incoming message payload size in bytes across single and continuation frames.
    /// `0` disables the payload limit.
    pub max_payload: usize,
    /// Optional server heartbeat ping interval in milliseconds.
    /// `None` or `Some(0)` disables server heartbeat pings.
    pub heartbeat_interval_ms: Option<u64>,
    /// Optional maximum time in milliseconds to wait for a pong before calling `terminate()`.
    /// Defaults to `heartbeat_interval_ms` when `None`.
    pub heartbeat_timeout_ms: Option<u64>,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            max_payload: DEFAULT_WS_MAX_PAYLOAD,
            heartbeat_interval_ms: None,
            heartbeat_timeout_ms: None,
        }
    }
}

/// WebSocket connection lifecycle state matching WHATWG `WebSocket.readyState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WsReadyState {
    Connecting = 0,
    Open = 1,
    Closing = 2,
    Closed = 3,
}

impl WsReadyState {
    fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::Connecting,
            1 => Self::Open,
            2 => Self::Closing,
            _ => Self::Closed,
        }
    }
}

/// Incoming or outgoing WebSocket message payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
}

enum WsCommand {
    Text(String),
    Binary(Vec<u8>),
    Ping,
    Close(Option<u16>, Option<String>),
    Terminate,
}

type MessageListener = Arc<dyn Fn(WsMessage) + Send + Sync + 'static>;
type CloseListener = Arc<dyn Fn(Option<u16>, String) + Send + Sync + 'static>;
type ErrorListener = Arc<dyn Fn(String) + Send + Sync + 'static>;

struct CloseState {
    closed: Option<(Option<u16>, String)>,
    listeners: Vec<CloseListener>,
}

struct WsInner {
    id: u64,
    protocol: Option<String>,
    ready_state: AtomicU8,
    pong_received: AtomicBool,
    pong_notify: Notify,
    closed_notify: Notify,
    cmd_tx: mpsc::UnboundedSender<WsCommand>,
    message_listeners: Mutex<Vec<MessageListener>>,
    close_state: Mutex<CloseState>,
    error_listeners: Mutex<Vec<ErrorListener>>,
}

impl WsInner {
    fn emit_message(&self, msg: WsMessage) {
        let listeners = self.message_listeners.lock().unwrap().clone();
        for cb in listeners {
            cb(msg.clone());
        }
    }

    fn emit_close(&self, code: Option<u16>, reason: String) {
        self.ready_state
            .store(WsReadyState::Closed as u8, Ordering::SeqCst);
        self.closed_notify.notify_waiters();
        let listeners = {
            let mut state = self.close_state.lock().unwrap();
            if state.closed.is_some() {
                return;
            }
            state.closed = Some((code, reason.clone()));
            std::mem::take(&mut state.listeners)
        };
        for cb in listeners {
            cb(code, reason.clone());
        }
    }

    fn emit_error(&self, err: String) {
        let listeners = self.error_listeners.lock().unwrap().clone();
        for cb in listeners {
            cb(err.clone());
        }
    }

    fn record_pong(&self) {
        self.pong_received.store(true, Ordering::SeqCst);
        self.pong_notify.notify_waiters();
    }
}

/// Runtime-neutral, `Send + Sync` server-side WebSocket connection handle.
#[derive(Clone)]
pub struct ServerWebSocket {
    inner: Arc<WsInner>,
}

impl ServerWebSocket {
    /// Returns the unique connection identifier.
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Returns the negotiated `Sec-WebSocket-Protocol`, if any.
    pub fn protocol(&self) -> Option<&str> {
        self.inner.protocol.as_deref()
    }

    /// Returns the current [`WsReadyState`].
    pub fn ready_state(&self) -> WsReadyState {
        WsReadyState::from_u8(self.inner.ready_state.load(Ordering::SeqCst))
    }

    /// Sends a UTF-8 text frame.
    pub fn send_text(&self, text: impl Into<String>) {
        if self.ready_state() == WsReadyState::Open {
            let _ = self.inner.cmd_tx.send(WsCommand::Text(text.into()));
        }
    }

    /// Sends a binary frame.
    pub fn send_binary(&self, data: impl Into<Vec<u8>>) {
        if self.ready_state() == WsReadyState::Open {
            let _ = self.inner.cmd_tx.send(WsCommand::Binary(data.into()));
        }
    }

    /// Sends a WebSocket message (text or binary).
    pub fn send(&self, msg: WsMessage) {
        match msg {
            WsMessage::Text(t) => self.send_text(t),
            WsMessage::Binary(b) => self.send_binary(b),
        }
    }

    /// Initiates a WebSocket close handshake with optional RFC 6455 close `code` and `reason`.
    pub fn close(&self, code: Option<u16>, reason: Option<String>) {
        let prev = self.inner.ready_state.load(Ordering::SeqCst);
        if prev == WsReadyState::Closed as u8 || prev == WsReadyState::Closing as u8 {
            return;
        }
        self.inner
            .ready_state
            .store(WsReadyState::Closing as u8, Ordering::SeqCst);
        self.inner.closed_notify.notify_waiters();
        let _ = self.inner.cmd_tx.send(WsCommand::Close(code, reason));
    }

    /// Abruptly terminates the underlying WebSocket transport without waiting for a close handshake.
    pub fn terminate(&self) {
        let prev = self.inner.ready_state.load(Ordering::SeqCst);
        if prev == WsReadyState::Closed as u8 {
            return;
        }
        self.inner
            .ready_state
            .store(WsReadyState::Closed as u8, Ordering::SeqCst);
        self.inner.closed_notify.notify_waiters();
        let _ = self.inner.cmd_tx.send(WsCommand::Terminate);
    }

    /// Registers a listener invoked for each incoming WebSocket message.
    pub fn on_message<F>(&self, listener: F)
    where
        F: Fn(WsMessage) + Send + Sync + 'static,
    {
        self.inner
            .message_listeners
            .lock()
            .unwrap()
            .push(Arc::new(listener));
    }

    /// Registers a listener invoked when the WebSocket connection closes.
    /// If the connection is already closed, invokes `listener` immediately with the preserved
    /// close code and reason.
    pub fn on_close<F>(&self, listener: F)
    where
        F: Fn(Option<u16>, String) + Send + Sync + 'static,
    {
        let already_closed = {
            let mut state = self.inner.close_state.lock().unwrap();
            if let Some(closed) = state.closed.clone() {
                Some(closed)
            } else {
                state.listeners.push(Arc::new(listener));
                return;
            }
        };
        if let Some((code, reason)) = already_closed {
            listener(code, reason);
        }
    }

    /// Registers a listener invoked on WebSocket protocol errors.
    pub fn on_error<F>(&self, listener: F)
    where
        F: Fn(String) + Send + Sync + 'static,
    {
        self.inner
            .error_listeners
            .lock()
            .unwrap()
            .push(Arc::new(listener));
    }
}

/// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`tchar+`).
pub fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'a'..=b'z'
            )
        })
}

/// Sanitizes custom `WsAcceptOptions` handshake headers:
/// - strips `\r` and `\n` characters from names and values
/// - drops empty or syntactically invalid header names
/// - blocks hop-by-hop headers (including tokens named in any `Connection` header)
/// - blocks reserved WebSocket handshake headers (`Sec-WebSocket-*`, `Upgrade`, `Connection`, `Content-Length`)
pub fn sanitize_ws_accept_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut blocked: HashSet<String> = UPGRADE_HOP_BY_HOP_HEADERS
        .iter()
        .chain(RESERVED_WS_HANDSHAKE_HEADERS.iter())
        .map(|s| (*s).to_owned())
        .collect();

    for (raw_name, raw_value) in headers {
        let clean_name: String = raw_name
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect::<String>()
            .trim()
            .to_ascii_lowercase();
        if clean_name == "connection" {
            for field in raw_value.split(',') {
                let normalized: String = field
                    .chars()
                    .filter(|&c| c != '\r' && c != '\n')
                    .collect::<String>()
                    .trim()
                    .to_ascii_lowercase();
                if !normalized.is_empty() {
                    blocked.insert(normalized);
                }
            }
        }
    }

    let mut sanitized = Vec::with_capacity(headers.len());
    for (raw_name, raw_value) in headers {
        let name: String = raw_name
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect::<String>()
            .trim()
            .to_owned();
        if !is_valid_http_token(&name) || blocked.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        let value: String = raw_value
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect();
        sanitized.push((name, value));
    }
    sanitized
}

/// Formats a pre-accept WebSocket upgrade HTTP rejection response while stripping
/// all hop-by-hop headers (including header names listed in `Connection`),
/// setting `content-length` and `connection: close`.
pub fn format_upgrade_rejection(response: &HttpResponseData) -> Vec<u8> {
    let status = response.status;
    let raw_status_text = if response.status_text.is_empty() {
        default_status_message(status)
    } else {
        response.status_text.as_str()
    };
    let status_text: String = raw_status_text
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();

    let mut lines = Vec::new();
    if status_text.is_empty() {
        lines.push(format!("HTTP/1.1 {status}"));
    } else {
        lines.push(format!("HTTP/1.1 {status} {status_text}"));
    }

    let mut blocked: HashSet<String> = UPGRADE_HOP_BY_HOP_HEADERS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    blocked.insert("content-length".to_owned());

    if let Some(conn) = response.headers.get("connection") {
        for field in conn.split(',') {
            let normalized: String = field
                .chars()
                .filter(|&c| c != '\r' && c != '\n')
                .collect::<String>()
                .trim()
                .to_ascii_lowercase();
            if !normalized.is_empty() {
                blocked.insert(normalized);
            }
        }
    }

    for (raw_name, raw_value) in response.headers.iter() {
        let name: String = raw_name
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect::<String>()
            .trim()
            .to_owned();
        if name.is_empty() || blocked.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        let value: String = raw_value
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect();
        lines.push(format!("{name}: {value}"));
    }

    lines.push(format!("content-length: {}", response.body.len()));
    lines.push("connection: close".to_owned());

    let mut out = (lines.join("\r\n") + "\r\n\r\n").into_bytes();
    out.extend_from_slice(&response.body);
    out
}

/// Writes a pre-accept HTTP rejection response directly to an upgraded `ntex` `IoBoxed`
/// and closes the underlying TCP stream.
pub async fn write_upgrade_rejection(mut io: IoBoxed, response: &HttpResponseData) {
    let raw = format_upgrade_rejection(response);
    let _ = io.write_all(&raw).await;
    let _ = io.flush().await;
    let _ = io.shutdown().await;
}

#[derive(Clone)]
struct WsConnState {
    io: IoRef,
    codec: WsCodec,
}

/// Error returned by [`WsMessageAssembler`] when an incoming frame violates configured bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsAssembleError {
    /// Payload size exceeded `max_payload` (RFC 6455 close code `1009`).
    PayloadTooLarge,
}

#[derive(Debug)]
struct ContinuationBuf {
    is_text: bool,
    buf: Vec<u8>,
}

/// Shared bounded RFC 6455 message assembler handling single-frame and fragmented
/// (`Frame::Continuation`) text and binary WebSocket messages.
#[derive(Debug)]
pub struct WsMessageAssembler {
    max_payload: usize,
    continuation: Option<ContinuationBuf>,
}

impl WsMessageAssembler {
    /// Creates a new [`WsMessageAssembler`] enforcing `max_payload` bytes (`0` disables the limit).
    pub fn new(max_payload: usize) -> Self {
        Self {
            max_payload,
            continuation: None,
        }
    }

    /// Returns the configured maximum payload size in bytes (`0` means unlimited).
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Clears any in-progress continuation buffer.
    pub fn reset(&mut self) {
        self.continuation = None;
    }

    #[inline]
    fn exceeds_limit(&self, size: usize) -> bool {
        self.max_payload > 0 && size > self.max_payload
    }

    /// Validates and converts a complete `Frame::Text` payload into [`WsMessage::Text`].
    pub fn push_text(&mut self, bytes: &[u8]) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        Ok(WsMessage::Text(String::from_utf8_lossy(bytes).into_owned()))
    }

    /// Validates and converts a complete `Frame::Binary` payload into [`WsMessage::Binary`].
    pub fn push_binary(&mut self, bytes: &[u8]) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        Ok(WsMessage::Binary(bytes.to_vec()))
    }

    /// Feeds an RFC 6455 `Frame::Continuation` item, returning `Ok(Some(msg))` when the final
    /// fragment completes a message or `Err(WsAssembleError::PayloadTooLarge)` before allocating
    /// beyond `max_payload`.
    pub fn push_continuation(&mut self, item: Item) -> Result<Option<WsMessage>, WsAssembleError> {
        match item {
            Item::FirstText(bytes) => {
                if self.exceeds_limit(bytes.len()) {
                    self.reset();
                    return Err(WsAssembleError::PayloadTooLarge);
                }
                self.continuation = Some(ContinuationBuf {
                    is_text: true,
                    buf: bytes.to_vec(),
                });
                Ok(None)
            }
            Item::FirstBinary(bytes) => {
                if self.exceeds_limit(bytes.len()) {
                    self.reset();
                    return Err(WsAssembleError::PayloadTooLarge);
                }
                self.continuation = Some(ContinuationBuf {
                    is_text: false,
                    buf: bytes.to_vec(),
                });
                Ok(None)
            }
            Item::Continue(bytes) => {
                if let Some(cont) = self.continuation.as_mut() {
                    let next_len = cont.buf.len().saturating_add(bytes.len());
                    if self.max_payload > 0 && next_len > self.max_payload {
                        self.reset();
                        return Err(WsAssembleError::PayloadTooLarge);
                    }
                    cont.buf.extend_from_slice(&bytes);
                }
                Ok(None)
            }
            Item::Last(bytes) => {
                if let Some(mut cont) = self.continuation.take() {
                    let next_len = cont.buf.len().saturating_add(bytes.len());
                    if self.max_payload > 0 && next_len > self.max_payload {
                        return Err(WsAssembleError::PayloadTooLarge);
                    }
                    cont.buf.extend_from_slice(&bytes);
                    let msg = if cont.is_text {
                        WsMessage::Text(String::from_utf8_lossy(&cont.buf).into_owned())
                    } else {
                        WsMessage::Binary(cont.buf)
                    };
                    return Ok(Some(msg));
                }
                Ok(None)
            }
        }
    }
}

struct WsFrameService {
    inner: Arc<WsInner>,
    assembler: Mutex<WsMessageAssembler>,
}

impl WsFrameService {
    fn reject_oversized(&self, conn: &WsConnState) -> Option<Message> {
        self.assembler.lock().unwrap().reset();
        let reason = CloseReason {
            code: CloseCode::Size,
            description: Some("Message too big".to_owned()),
        };
        self.inner
            .emit_error("WebSocket payload too big".to_owned());
        if !conn.codec.is_closed() {
            let _ = conn.io.encode(Message::Close(Some(reason)), &conn.codec);
        }
        conn.io.close();
        self.inner
            .emit_close(Some(1009), "Message too big".to_owned());
        None
    }

    fn handle_frame(
        &self,
        frame: Frame,
        conn: &WsConnState,
    ) -> Result<Option<Message>, std::io::Error> {
        match frame {
            Frame::Text(bytes) => match self.assembler.lock().unwrap().push_text(&bytes) {
                Ok(msg) => {
                    self.inner.emit_message(msg);
                    Ok(None)
                }
                Err(WsAssembleError::PayloadTooLarge) => Ok(self.reject_oversized(conn)),
            },
            Frame::Binary(bytes) => match self.assembler.lock().unwrap().push_binary(&bytes) {
                Ok(msg) => {
                    self.inner.emit_message(msg);
                    Ok(None)
                }
                Err(WsAssembleError::PayloadTooLarge) => Ok(self.reject_oversized(conn)),
            },
            Frame::Continuation(item) => {
                match self.assembler.lock().unwrap().push_continuation(item) {
                    Ok(Some(msg)) => {
                        self.inner.emit_message(msg);
                        Ok(None)
                    }
                    Ok(None) => Ok(None),
                    Err(WsAssembleError::PayloadTooLarge) => Ok(self.reject_oversized(conn)),
                }
            }
            Frame::Ping(bytes) => Ok(Some(Message::Pong(bytes))),
            Frame::Pong(_) => {
                self.inner.record_pong();
                Ok(None)
            }
            Frame::Close(reason) => {
                let (code, desc) = match &reason {
                    Some(r) => {
                        let c: u16 = r.code.into();
                        (Some(c), r.description.clone().unwrap_or_default())
                    }
                    None => (None, String::new()),
                };
                self.inner.emit_close(code, desc);
                let reply_reason = reason.map(|r| {
                    if r.code == CloseCode::Extension {
                        CloseReason::from(CloseCode::Normal)
                    } else {
                        r
                    }
                });
                let io = conn.io.clone();
                ntex::rt::spawn(async move {
                    io.close();
                });
                if conn.codec.is_closed() {
                    Ok(None)
                } else {
                    Ok(Some(Message::Close(reply_reason)))
                }
            }
        }
    }
}

impl Service<WsConnState, DispatchItem<WsCodec>> for WsFrameService {
    type Res = Option<Message>;
    type Error = std::io::Error;

    async fn call(
        &self,
        item: DispatchItem<WsCodec>,
        ctx: Ctx<'_, Self, WsConnState>,
    ) -> Result<Self::Res, Self::Error> {
        let conn = ctx.st();
        match item {
            DispatchItem::Item(frame) => self.handle_frame(frame, conn),
            DispatchItem::Control(_) | DispatchItem::Stop(Reason::Io(None)) => Ok(None),
            DispatchItem::Stop(Reason::Service) => Ok(Some(Message::Close(Some(CloseReason {
                code: CloseCode::Away,
                description: None,
            })))),
            DispatchItem::Stop(Reason::Decoder(err)) => {
                let (close_code, close_num, desc) = match err {
                    ProtocolError::Overflow => (CloseCode::Size, 1009u16, "Message too big"),
                    _ => (CloseCode::Protocol, 1002u16, "Protocol error"),
                };
                self.inner.emit_error(err.to_string());
                if !conn.codec.is_closed() {
                    let reason = CloseReason {
                        code: close_code,
                        description: Some(desc.to_owned()),
                    };
                    let _ = conn.io.encode(Message::Close(Some(reason)), &conn.codec);
                }
                conn.io.close();
                self.inner.emit_close(Some(close_num), desc.to_owned());
                Ok(None)
            }
            DispatchItem::Stop(Reason::Encoder(err)) => {
                self.inner.emit_error(err.to_string());
                conn.io.close();
                Ok(None)
            }
            DispatchItem::Stop(Reason::Io(Some(err))) => {
                self.inner.emit_error(err.to_string());
                Ok(None)
            }
            DispatchItem::Stop(Reason::KeepAlive | Reason::ReadTimeout | Reason::WriteTimeout) => {
                conn.io.terminate();
                Ok(None)
            }
        }
    }
}

fn spawn_writer_task(
    mut cmd_rx: mpsc::UnboundedReceiver<WsCommand>,
    io: IoRef,
    codec: WsCodec,
    inner: Arc<WsInner>,
) {
    ntex::rt::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                WsCommand::Text(text) => {
                    let _ = io.encode(Message::Text(text.into()), &codec);
                }
                WsCommand::Binary(data) => {
                    let _ = io.encode(Message::Binary(NtexBytes::from(data)), &codec);
                }
                WsCommand::Ping => {
                    if !codec.is_closed() {
                        let _ = io.encode(Message::Ping(NtexBytes::new()), &codec);
                    }
                }
                WsCommand::Close(code, reason) => {
                    let desc = reason.clone().unwrap_or_default();
                    let wire_reason = code.map(|c| CloseReason {
                        code: CloseCode::from(c),
                        description: reason,
                    });
                    if !codec.is_closed() {
                        let _ = io.encode(Message::Close(wire_reason), &codec);
                    }
                    io.close();
                    inner.emit_close(code, desc);
                    break;
                }
                WsCommand::Terminate => {
                    io.terminate();
                    inner.emit_close(None, String::new());
                    break;
                }
            }
        }
    });
}

struct HeartbeatTaskGuard {
    counter: Option<Arc<AtomicUsize>>,
}

impl HeartbeatTaskGuard {
    fn new(counter: Option<Arc<AtomicUsize>>) -> Self {
        if let Some(ref c) = counter {
            c.fetch_add(1, Ordering::SeqCst);
        }
        Self { counter }
    }
}

impl Drop for HeartbeatTaskGuard {
    fn drop(&mut self) {
        if let Some(ref c) = self.counter {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn spawn_heartbeat_task(
    ws: ServerWebSocket,
    interval_ms: u64,
    timeout_ms: u64,
    shutdown: Option<Arc<Notify>>,
    active_heartbeats: Option<Arc<AtomicUsize>>,
) {
    let inner = Arc::clone(&ws.inner);
    let guard = HeartbeatTaskGuard::new(active_heartbeats);
    ntex::rt::spawn(async move {
        let _guard = guard;
        let interval = Duration::from_millis(interval_ms);
        let timeout = Duration::from_millis(timeout_ms.max(1));
        loop {
            if ws.ready_state() != WsReadyState::Open {
                break;
            }
            if let Some(ref sd) = shutdown {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = inner.closed_notify.notified() => break,
                    _ = sd.notified() => break,
                }
            } else {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = inner.closed_notify.notified() => break,
                }
            }
            if ws.ready_state() != WsReadyState::Open {
                break;
            }
            inner.pong_received.store(false, Ordering::SeqCst);
            if inner.cmd_tx.send(WsCommand::Ping).is_err() {
                break;
            }

            let deadline = tokio::time::sleep(timeout);
            tokio::pin!(deadline);
            let mut got_pong = false;
            loop {
                if inner.pong_received.load(Ordering::SeqCst) {
                    got_pong = true;
                    break;
                }
                if ws.ready_state() != WsReadyState::Open {
                    return;
                }
                if let Some(ref sd) = shutdown {
                    tokio::select! {
                        _ = inner.pong_notify.notified() => {
                            if inner.pong_received.load(Ordering::SeqCst) {
                                got_pong = true;
                                break;
                            }
                        }
                        _ = inner.closed_notify.notified() => return,
                        _ = sd.notified() => return,
                        _ = &mut deadline => break,
                    }
                } else {
                    tokio::select! {
                        _ = inner.pong_notify.notified() => {
                            if inner.pong_received.load(Ordering::SeqCst) {
                                got_pong = true;
                                break;
                            }
                        }
                        _ = inner.closed_notify.notified() => return,
                        _ = &mut deadline => break,
                    }
                }
            }
            if !got_pong && ws.ready_state() == WsReadyState::Open {
                ws.terminate();
                break;
            }
        }
    });
}

/// Performs the WebSocket handshake on the current `ntex` worker thread with optional
/// [`WsAcceptOptions`] (`protocol` negotiation and sanitized extra headers) and [`WsConfig`]
/// (`max_payload` and server heartbeat ping/pong timeouts), returning a `Send + Sync`
/// [`ServerWebSocket`] handle once the handshake is live.
pub async fn accept_ntex_websocket(
    req: HttpRequest,
    options: WsAcceptOptions,
    config: WsConfig,
) -> Result<ServerWebSocket, ServerError> {
    accept_ntex_websocket_with_shutdown(req, options, config, None, None).await
}

pub(crate) async fn accept_ntex_websocket_with_shutdown(
    req: HttpRequest,
    options: WsAcceptOptions,
    config: WsConfig,
    shutdown: Option<Arc<Notify>>,
    active_heartbeats: Option<Arc<AtomicUsize>>,
) -> Result<ServerWebSocket, ServerError> {
    let mut res_builder = match ntex_ws::handshake(req.head()) {
        Ok(b) => b,
        Err(err) => {
            if let Some((io, _codec)) = req.head().take_io() {
                write_upgrade_rejection(io, &HttpResponseData::empty(400)).await;
            }
            return Err(HttpError::new(400, Some(err.to_string())).into());
        }
    };

    let negotiated_protocol = if let Some(ref proto) = options.protocol {
        if !is_valid_http_token(proto) || !ws::subprotocols(&req).any(|offered| offered == proto) {
            if let Some((io, _codec)) = req.head().take_io() {
                write_upgrade_rejection(io, &HttpResponseData::empty(400)).await;
            }
            return Err(HttpError::new(400, Some("Invalid WebSocket subprotocol")).into());
        }
        res_builder.set_header(SEC_WEBSOCKET_PROTOCOL, proto.as_str());
        Some(proto.clone())
    } else {
        None
    };

    for (name, value) in sanitize_ws_accept_headers(&options.headers) {
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            res_builder.header(hname, hval);
        }
    }

    let Some((io, h1_codec)) = req.head().take_io() else {
        return Err(ServerError::internal("websocket upgrade io unavailable"));
    };

    let res = res_builder.build().into_parts().0;
    if io
        .encode(h1::Message::Item((res, BodySize::Empty)), &h1_codec)
        .is_err()
    {
        return Err(ServerError::internal(
            "failed to encode websocket handshake",
        ));
    }

    let effective_max = if config.max_payload == 0 {
        usize::MAX
    } else {
        config.max_payload
    };
    let ws_codec = WsCodec::new()
        .max_size(effective_max)
        .max_message_size(effective_max);
    let io_ref = io.get_ref();

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<WsCommand>();
    let (ready_tx, ready_rx) = oneshot::channel::<Result<ServerWebSocket, ServerError>>();

    let inner = Arc::new(WsInner {
        id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
        protocol: negotiated_protocol,
        ready_state: AtomicU8::new(WsReadyState::Open as u8),
        pong_received: AtomicBool::new(true),
        pong_notify: Notify::new(),
        closed_notify: Notify::new(),
        cmd_tx,
        message_listeners: Mutex::new(Vec::new()),
        close_state: Mutex::new(CloseState {
            closed: None,
            listeners: Vec::new(),
        }),
        error_listeners: Mutex::new(Vec::new()),
    });

    spawn_writer_task(cmd_rx, io_ref.clone(), ws_codec.clone(), Arc::clone(&inner));

    let ws_handle = ServerWebSocket {
        inner: Arc::clone(&inner),
    };

    if let Some(interval_ms) = config.heartbeat_interval_ms.filter(|&ms| ms > 0) {
        let timeout_ms = config.heartbeat_timeout_ms.unwrap_or(interval_ms);
        spawn_heartbeat_task(
            ws_handle.clone(),
            interval_ms,
            timeout_ms,
            shutdown,
            active_heartbeats,
        );
    }

    let service = WsFrameService {
        inner: Arc::clone(&inner),
        assembler: Mutex::new(WsMessageAssembler::new(config.max_payload)),
    };
    let conn_state = WsConnState {
        io: io_ref,
        codec: ws_codec.clone(),
    };

    let inner_done = Arc::clone(&inner);
    ntex::rt::spawn(async move {
        let _ = Dispatcher::new(io, ws_codec, Pipeline::new(conn_state, service))
            .keepalive_timeout(Seconds::ZERO)
            .skip_first_frame_timeout()
            .await;
        inner_done.emit_close(None, String::new());
    });

    let _ = ready_tx.send(Ok(ws_handle));
    ready_rx
        .await
        .map_err(|_| ServerError::internal("websocket handshake failed"))?
}
