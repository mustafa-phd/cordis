//! Runtime-neutral [`ServerWebSocket`] handle backed by `ntex::ws` and
//! pre-accept WebSocket upgrade rejection writer with hop-by-hop header stripping,
//! matching `packages/server/core/src/websocket.ts` and `packages/server/core/src/node.ts`.

use cordis_core::lock::lock;
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ntex::http::body::BodySize;
use ntex::http::h1;
use ntex::http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use ntex::io::{DispatchItem, Dispatcher, IoBoxed, IoRef, Reason};
use ntex::service::{Ctx, Pipeline, Service};
use ntex::time::Seconds;
use ntex::util::Bytes as NtexBytes;
use ntex::web::{HttpRequest, ws};
use ntex::ws::{
    self as ntex_ws, CloseCode, CloseReason, Codec as WsCodec, Frame, Item, Message,
    error::ProtocolError,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::body::HttpResponseData;
use crate::error::{HttpError, ServerError, default_status_message};
use crate::http_util::{HOP_BY_HOP_HEADERS, collect_connection_tokens};
use crate::protocol::{DEFAULT_WS_MAX_PAYLOAD, WsAcceptOptions};

pub use crate::http_util::is_valid_http_token;

static NEXT_WS_ID: AtomicU64 = AtomicU64::new(1);

const RESERVED_WS_HANDSHAKE_HEADERS: &[&str] = &[
    "content-length",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "sec-websocket-key",
    "sec-websocket-protocol",
    "sec-websocket-version",
];

/// Default bounded outbound data queue capacity per WebSocket connection.
pub const DEFAULT_WS_SEND_QUEUE_CAPACITY: usize = 256;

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
    /// Bounded outbound data queue capacity per connection (`0` clamps to `1`).
    /// Defaults to [`DEFAULT_WS_SEND_QUEUE_CAPACITY`] (`256`).
    pub send_queue_capacity: usize,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            max_payload: DEFAULT_WS_MAX_PAYLOAD,
            heartbeat_interval_ms: None,
            heartbeat_timeout_ms: None,
            send_queue_capacity: DEFAULT_WS_SEND_QUEUE_CAPACITY,
        }
    }
}

/// Error returned by [`ServerWebSocket::try_send_text`] and [`ServerWebSocket::try_send_binary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsSendError {
    /// The WebSocket is not open (closing or closed).
    Closed,
    /// The bounded outbound data queue is full; an error was emitted and the slow peer was terminated.
    QueueFull,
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

enum WsDataCommand {
    Text(String),
    Binary(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
enum WsControlCommand {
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
    data_tx: mpsc::Sender<WsDataCommand>,
    ctrl_tx: mpsc::UnboundedSender<WsControlCommand>,
    message_listeners: Mutex<Arc<[MessageListener]>>,
    close_state: Mutex<CloseState>,
    error_listeners: Mutex<Vec<ErrorListener>>,
}

impl WsInner {
    fn emit_message(&self, msg: WsMessage) {
        let listeners = Arc::clone(&lock(&self.message_listeners));
        let Some((last, rest)) = listeners.split_last() else {
            return;
        };
        for cb in rest {
            cb(msg.clone());
        }
        last(msg);
    }

    fn emit_close(&self, code: Option<u16>, reason: String) {
        self.ready_state
            .store(WsReadyState::Closed as u8, Ordering::SeqCst);
        self.closed_notify.notify_waiters();
        let listeners = {
            let mut state = lock(&self.close_state);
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
        let listeners = lock(&self.error_listeners).clone();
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

    fn try_send_data(&self, cmd: WsDataCommand) -> Result<(), WsSendError> {
        if self.ready_state() != WsReadyState::Open {
            return Err(WsSendError::Closed);
        }
        match self.inner.data_tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.inner
                    .emit_error("WebSocket send queue overflow (slow consumer)".to_owned());
                self.terminate();
                Err(WsSendError::QueueFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(WsSendError::Closed),
        }
    }

    /// Attempts to enqueue a UTF-8 text frame onto the bounded outbound data queue.
    ///
    /// On queue overflow, emits an error event, terminates the stalled peer via the
    /// priority control path, and returns [`WsSendError::QueueFull`].
    pub fn try_send_text(&self, text: impl Into<String>) -> Result<(), WsSendError> {
        self.try_send_data(WsDataCommand::Text(text.into()))
    }

    /// Attempts to enqueue a binary frame onto the bounded outbound data queue.
    ///
    /// On queue overflow, emits an error event, terminates the stalled peer via the
    /// priority control path, and returns [`WsSendError::QueueFull`].
    pub fn try_send_binary(&self, data: impl Into<Vec<u8>>) -> Result<(), WsSendError> {
        self.try_send_data(WsDataCommand::Binary(data.into()))
    }

    /// Sends a UTF-8 text frame (non-blocking; disconnects slow peers on queue overflow).
    pub fn send_text(&self, text: impl Into<String>) {
        let _ = self.try_send_text(text);
    }

    /// Sends a binary frame (non-blocking; disconnects slow peers on queue overflow).
    pub fn send_binary(&self, data: impl Into<Vec<u8>>) {
        let _ = self.try_send_binary(data);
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
        if self
            .inner
            .ready_state
            .compare_exchange(
                WsReadyState::Open as u8,
                WsReadyState::Closing as u8,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return;
        }
        self.inner.closed_notify.notify_waiters();
        let _ = self
            .inner
            .ctrl_tx
            .send(WsControlCommand::Close(code, reason));
    }

    /// Abruptly terminates the underlying WebSocket transport without waiting for a close handshake.
    pub fn terminate(&self) {
        let prev = self
            .inner
            .ready_state
            .swap(WsReadyState::Closed as u8, Ordering::SeqCst);
        if prev == WsReadyState::Closed as u8 {
            return;
        }
        self.inner.closed_notify.notify_waiters();
        let _ = self.inner.ctrl_tx.send(WsControlCommand::Terminate);
    }

    /// Registers a listener invoked for each incoming WebSocket message.
    pub fn on_message<F>(&self, listener: F)
    where
        F: Fn(WsMessage) + Send + Sync + 'static,
    {
        let mut guard = lock(&self.inner.message_listeners);
        let mut next = Vec::with_capacity(guard.len() + 1);
        next.extend(guard.iter().cloned());
        next.push(Arc::new(listener));
        *guard = Arc::from(next);
    }

    /// Registers a listener invoked when the WebSocket connection closes.
    /// If the connection is already closed, invokes `listener` immediately with the preserved
    /// close code and reason.
    pub fn on_close<F>(&self, listener: F)
    where
        F: Fn(Option<u16>, String) + Send + Sync + 'static,
    {
        let already_closed = {
            let mut state = lock(&self.inner.close_state);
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
        lock(&self.inner.error_listeners).push(Arc::new(listener));
    }

    #[cfg(test)]
    pub(crate) fn new_for_test() -> Self {
        Self::new_for_test_with_channels(DEFAULT_WS_SEND_QUEUE_CAPACITY).0
    }

    #[cfg(test)]
    fn new_for_test_with_channels(
        capacity: usize,
    ) -> (
        Self,
        mpsc::Receiver<WsDataCommand>,
        mpsc::UnboundedReceiver<WsControlCommand>,
    ) {
        let (data_tx, data_rx) = mpsc::channel(capacity.max(1));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(WsInner {
            id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
            protocol: None,
            ready_state: AtomicU8::new(WsReadyState::Open as u8),
            pong_received: AtomicBool::new(false),
            pong_notify: Notify::new(),
            closed_notify: Notify::new(),
            data_tx,
            ctrl_tx,
            message_listeners: Mutex::new(Arc::from([])),
            close_state: Mutex::new(CloseState {
                closed: None,
                listeners: Vec::new(),
            }),
            error_listeners: Mutex::new(Vec::new()),
        });
        (Self { inner }, data_rx, ctrl_rx)
    }
}

/// Sanitizes custom `WsAcceptOptions` handshake headers:
/// - strips `\r` and `\n` characters from names and values
/// - drops empty or syntactically invalid header names
/// - blocks hop-by-hop headers (including tokens named in any `Connection` header)
/// - blocks reserved WebSocket handshake headers (`Sec-WebSocket-*`, `Upgrade`, `Connection`, `Content-Length`)
pub fn sanitize_ws_accept_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut blocked: HashSet<String> = HOP_BY_HOP_HEADERS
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
            collect_connection_tokens(raw_value, &mut blocked);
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

    let mut blocked: HashSet<String> = HOP_BY_HOP_HEADERS.iter().map(|s| (*s).to_owned()).collect();
    blocked.insert("content-length".to_owned());

    if let Some(conn) = response.headers.get("connection") {
        collect_connection_tokens(&conn, &mut blocked);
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
        let text = match std::str::from_utf8(bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => String::from_utf8_lossy(bytes).into_owned(),
        };
        Ok(WsMessage::Text(text))
    }

    /// Validates and converts an owned `Frame::Text` buffer into [`WsMessage::Text`],
    /// checking UTF-8 validity before falling back to lossy conversion.
    pub fn push_text_bytes(&mut self, bytes: NtexBytes) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        let text = match std::str::from_utf8(&bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
        };
        Ok(WsMessage::Text(text))
    }

    /// Validates and converts a complete `Frame::Binary` payload into [`WsMessage::Binary`].
    pub fn push_binary(&mut self, bytes: &[u8]) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        Ok(WsMessage::Binary(bytes.to_vec()))
    }

    /// Validates and converts an owned `Frame::Binary` buffer into [`WsMessage::Binary`].
    pub fn push_binary_bytes(&mut self, bytes: NtexBytes) -> Result<WsMessage, WsAssembleError> {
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
                        let text = match String::from_utf8(cont.buf) {
                            Ok(s) => s,
                            Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
                        };
                        WsMessage::Text(text)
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
    assembler: RefCell<WsMessageAssembler>,
}

impl WsFrameService {
    fn reject_oversized(&self, conn: &WsConnState) -> Option<Message> {
        self.assembler.borrow_mut().reset();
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
            Frame::Text(bytes) => {
                let res = self.assembler.borrow_mut().push_text_bytes(bytes);
                match res {
                    Ok(msg) => {
                        self.inner.emit_message(msg);
                        Ok(None)
                    }
                    Err(WsAssembleError::PayloadTooLarge) => Ok(self.reject_oversized(conn)),
                }
            }
            Frame::Binary(bytes) => {
                let res = self.assembler.borrow_mut().push_binary_bytes(bytes);
                match res {
                    Ok(msg) => {
                        self.inner.emit_message(msg);
                        Ok(None)
                    }
                    Err(WsAssembleError::PayloadTooLarge) => Ok(self.reject_oversized(conn)),
                }
            }
            Frame::Continuation(item) => {
                let res = self.assembler.borrow_mut().push_continuation(item);
                match res {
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
    mut ctrl_rx: mpsc::UnboundedReceiver<WsControlCommand>,
    mut data_rx: mpsc::Receiver<WsDataCommand>,
    io: IoRef,
    codec: WsCodec,
    inner: Arc<WsInner>,
) {
    ntex::rt::spawn(async move {
        loop {
            tokio::select! {
                biased;
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(WsControlCommand::Ping) => {
                            if !codec.is_closed() {
                                let _ = io.encode(Message::Ping(NtexBytes::new()), &codec);
                            }
                        }
                        Some(WsControlCommand::Close(code, reason)) => {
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
                        Some(WsControlCommand::Terminate) => {
                            io.terminate();
                            inner.emit_close(None, String::new());
                            break;
                        }
                        None => break,
                    }
                }
                data = data_rx.recv() => {
                    match data {
                        Some(WsDataCommand::Text(text)) => {
                            let _ = io.encode(Message::Text(text.into()), &codec);
                        }
                        Some(WsDataCommand::Binary(data)) => {
                            let _ = io.encode(Message::Binary(NtexBytes::from(data)), &codec);
                        }
                        None => break,
                    }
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
            if inner.ctrl_tx.send(WsControlCommand::Ping).is_err() {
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

    let queue_capacity = config.send_queue_capacity.max(1);
    let (data_tx, data_rx) = mpsc::channel::<WsDataCommand>(queue_capacity);
    let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<WsControlCommand>();
    let (ready_tx, ready_rx) = oneshot::channel::<Result<ServerWebSocket, ServerError>>();

    let inner = Arc::new(WsInner {
        id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
        protocol: negotiated_protocol,
        ready_state: AtomicU8::new(WsReadyState::Open as u8),
        pong_received: AtomicBool::new(true),
        pong_notify: Notify::new(),
        closed_notify: Notify::new(),
        data_tx,
        ctrl_tx,
        message_listeners: Mutex::new(Arc::from([])),
        close_state: Mutex::new(CloseState {
            closed: None,
            listeners: Vec::new(),
        }),
        error_listeners: Mutex::new(Vec::new()),
    });

    spawn_writer_task(
        ctrl_rx,
        data_rx,
        io_ref.clone(),
        ws_codec.clone(),
        Arc::clone(&inner),
    );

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
        assembler: RefCell::new(WsMessageAssembler::new(config.max_payload)),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_bounded_queue_overflow_emits_error_and_terminates_slow_peer() {
        let (ws, mut data_rx, mut ctrl_rx) = ServerWebSocket::new_for_test_with_channels(3);
        let errors = Arc::new(Mutex::new(Vec::<String>::new()));
        let errors_cb = Arc::clone(&errors);
        ws.on_error(move |msg| {
            lock(&errors_cb).push(msg);
        });

        // Fill the bounded data queue up to capacity without draining it (simulating a slow peer).
        assert_eq!(ws.try_send_text("m1"), Ok(()));
        assert_eq!(ws.try_send_binary(vec![1, 2]), Ok(()));
        assert_eq!(ws.try_send_text("m3"), Ok(()));
        assert_eq!(ws.ready_state(), WsReadyState::Open);
        assert!(ctrl_rx.try_recv().is_err());

        // The 4th send overflows the bounded queue: emits an error, terminates via control path,
        // and returns QueueFull without growing memory beyond capacity.
        assert_eq!(ws.try_send_text("m4"), Err(WsSendError::QueueFull));
        assert_eq!(ws.ready_state(), WsReadyState::Closed);
        assert_eq!(lock(&errors).len(), 1);
        assert!(lock(&errors)[0].contains("overflow"));
        assert_eq!(ctrl_rx.try_recv().ok(), Some(WsControlCommand::Terminate));

        // Subsequent sends fail fast as Closed without emitting duplicate errors or enqueueing data.
        assert_eq!(ws.try_send_text("m5"), Err(WsSendError::Closed));
        assert_eq!(ws.try_send_binary(vec![9]), Err(WsSendError::Closed));
        assert_eq!(lock(&errors).len(), 1);

        // Exactly 3 data messages were buffered (strictly bounded).
        let mut drained = 0;
        while data_rx.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, 3);
    }

    #[test]
    fn ws_control_path_close_and_ping_do_not_block_when_data_queue_is_full() {
        let (ws, _data_rx, mut ctrl_rx) = ServerWebSocket::new_for_test_with_channels(2);

        // Fill data queue completely.
        assert_eq!(ws.try_send_text("d1"), Ok(()));
        assert_eq!(ws.try_send_text("d2"), Ok(()));

        // Heartbeat Ping and Close use the dedicated control path and succeed immediately
        // even though data_tx has 0 remaining capacity.
        assert!(ws.inner.ctrl_tx.send(WsControlCommand::Ping).is_ok());
        ws.close(Some(1000), Some("normal".to_owned()));
        assert_eq!(ws.ready_state(), WsReadyState::Closing);

        assert_eq!(ctrl_rx.try_recv().ok(), Some(WsControlCommand::Ping));
        assert_eq!(
            ctrl_rx.try_recv().ok(),
            Some(WsControlCommand::Close(
                Some(1000),
                Some("normal".to_owned())
            ))
        );

        // Terminate can still escalate from Closing to Closed immediately via control path.
        ws.terminate();
        assert_eq!(ws.ready_state(), WsReadyState::Closed);
        assert_eq!(ctrl_rx.try_recv().ok(), Some(WsControlCommand::Terminate));
    }

    #[test]
    fn ws_config_default_send_queue_capacity() {
        let cfg = WsConfig::default();
        assert_eq!(cfg.send_queue_capacity, DEFAULT_WS_SEND_QUEUE_CAPACITY);
        assert_eq!(cfg.send_queue_capacity, 256);
    }

    #[test]
    fn ws_emit_message_zero_single_and_multi_listener_fanout() {
        let ws = ServerWebSocket::new_for_test();

        // Zero listeners: returns early without panicking.
        ws.inner.emit_message(WsMessage::Text("dropped".to_owned()));

        // Single listener: receives moved payload.
        let received_a = Arc::new(Mutex::new(Vec::<WsMessage>::new()));
        let a_cb = Arc::clone(&received_a);
        ws.on_message(move |msg| {
            lock(&a_cb).push(msg);
        });
        ws.inner.emit_message(WsMessage::Text("hello".to_owned()));
        ws.inner.emit_message(WsMessage::Binary(vec![1, 2, 3]));
        assert_eq!(
            *lock(&received_a),
            vec![
                WsMessage::Text("hello".to_owned()),
                WsMessage::Binary(vec![1, 2, 3]),
            ]
        );

        // Multi-listener fan-out: all listeners receive the message in registration order.
        let order = Arc::new(Mutex::new(Vec::<(&'static str, WsMessage)>::new()));
        let ws_multi = ServerWebSocket::new_for_test();
        for tag in ["first", "second", "third"] {
            let order_cb = Arc::clone(&order);
            ws_multi.on_message(move |msg| {
                lock(&order_cb).push((tag, msg));
            });
        }
        ws_multi
            .inner
            .emit_message(WsMessage::Text("broadcast".to_owned()));
        assert_eq!(
            *lock(&order),
            vec![
                ("first", WsMessage::Text("broadcast".to_owned())),
                ("second", WsMessage::Text("broadcast".to_owned())),
                ("third", WsMessage::Text("broadcast".to_owned())),
            ]
        );
    }

    #[test]
    fn ws_reentrant_on_message_registration_applies_to_subsequent_frames() {
        let ws = ServerWebSocket::new_for_test();
        let ws_for_cb = ws.clone();
        let registered = Arc::new(AtomicBool::new(false));
        let registered_cb = Arc::clone(&registered);
        let late_hits = Arc::new(Mutex::new(Vec::<WsMessage>::new()));
        let late_hits_cb = Arc::clone(&late_hits);

        ws.on_message(move |_msg| {
            if !registered_cb.swap(true, Ordering::SeqCst) {
                let late = Arc::clone(&late_hits_cb);
                ws_for_cb.on_message(move |m| {
                    lock(&late).push(m);
                });
            }
        });

        // First frame registers the second listener without deadlocking; the new listener
        // does not run for the in-flight frame.
        ws.inner.emit_message(WsMessage::Text("frame-1".to_owned()));
        assert!(registered.load(Ordering::SeqCst));
        assert!(lock(&late_hits).is_empty());

        // Second frame invokes the newly registered listener.
        ws.inner.emit_message(WsMessage::Text("frame-2".to_owned()));
        assert_eq!(
            *lock(&late_hits),
            vec![WsMessage::Text("frame-2".to_owned())]
        );
    }

    #[test]
    fn ws_assembler_owned_bytes_continuation_invalid_utf8_and_payload_limit() {
        let mut assembler = WsMessageAssembler::new(10);

        // Owned single-frame text & binary helpers.
        assert_eq!(
            assembler.push_text_bytes(NtexBytes::from_static(b"hello")),
            Ok(WsMessage::Text("hello".to_owned()))
        );
        assert_eq!(
            assembler.push_binary_bytes(NtexBytes::from_static(b"\x01\x02\x03")),
            Ok(WsMessage::Binary(vec![1, 2, 3]))
        );

        // Invalid UTF-8 fallback on slice and owned text helpers.
        let invalid = [b'a', 0xff, b'b'];
        assert_eq!(
            assembler.push_text(&invalid),
            Ok(WsMessage::Text("a\u{FFFD}b".to_owned()))
        );
        assert_eq!(
            assembler.push_text_bytes(NtexBytes::copy_from_slice(&invalid)),
            Ok(WsMessage::Text("a\u{FFFD}b".to_owned()))
        );

        // Fragmented text continuation frames (valid UTF-8).
        assert_eq!(
            assembler.push_continuation(Item::FirstText(NtexBytes::from_static(b"hel"))),
            Ok(None)
        );
        assert_eq!(
            assembler.push_continuation(Item::Continue(NtexBytes::from_static(b"lo "))),
            Ok(None)
        );
        assert_eq!(
            assembler.push_continuation(Item::Last(NtexBytes::from_static(b"ws!"))),
            Ok(Some(WsMessage::Text("hello ws!".to_owned())))
        );

        // Fragmented text continuation frames with invalid UTF-8 fallback.
        assert_eq!(
            assembler.push_continuation(Item::FirstText(NtexBytes::from_static(b"ok"))),
            Ok(None)
        );
        assert_eq!(
            assembler.push_continuation(Item::Last(NtexBytes::copy_from_slice(&[0xfe, b'!']))),
            Ok(Some(WsMessage::Text("ok\u{FFFD}!".to_owned())))
        );

        // Fragmented binary continuation frames.
        assert_eq!(
            assembler.push_continuation(Item::FirstBinary(NtexBytes::from_static(b"\x01\x02"))),
            Ok(None)
        );
        assert_eq!(
            assembler.push_continuation(Item::Last(NtexBytes::from_static(b"\x03\x04"))),
            Ok(Some(WsMessage::Binary(vec![1, 2, 3, 4])))
        );

        // PayloadTooLarge rejection on single-frame text/binary and continuation frames.
        assert_eq!(
            assembler.push_text_bytes(NtexBytes::from_static(b"01234567890")),
            Err(WsAssembleError::PayloadTooLarge)
        );
        assert_eq!(
            assembler.push_binary_bytes(NtexBytes::from_static(b"01234567890")),
            Err(WsAssembleError::PayloadTooLarge)
        );
        assert_eq!(
            assembler.push_continuation(Item::FirstText(NtexBytes::from_static(b"123456"))),
            Ok(None)
        );
        assert_eq!(
            assembler.push_continuation(Item::Continue(NtexBytes::from_static(b"78901"))),
            Err(WsAssembleError::PayloadTooLarge)
        );
        // Continuation buffer was reset after PayloadTooLarge.
        assert_eq!(
            assembler.push_continuation(Item::Last(NtexBytes::from_static(b"tail"))),
            Ok(None)
        );
    }
}
