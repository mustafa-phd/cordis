//! Runtime-neutral [`ServerWebSocket`] handle backed by `ntex::web::ws` and
//! pre-accept WebSocket upgrade rejection writer with hop-by-hop header stripping,
//! matching `packages/server/core/src/websocket.ts` and `packages/server/core/src/node.ts`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use ntex::io::IoBoxed;
use ntex::service::{Ctx, Service};
use ntex::util::Bytes as NtexBytes;
use ntex::web::{ws, HttpRequest};
use ntex::ws::{CloseCode, CloseReason, Frame, Message, WsSink};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};

use crate::body::HttpResponseData;
use crate::error::{default_status_message, ServerError};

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
    Close(Option<CloseReason>),
}

type MessageListener = Arc<dyn Fn(WsMessage) + Send + Sync + 'static>;
type CloseListener = Arc<dyn Fn(Option<u16>, String) + Send + Sync + 'static>;
type ErrorListener = Arc<dyn Fn(String) + Send + Sync + 'static>;

struct WsInner {
    id: u64,
    ready_state: AtomicU8,
    closed_emitted: AtomicBool,
    cmd_tx: mpsc::UnboundedSender<WsCommand>,
    message_listeners: Mutex<Vec<MessageListener>>,
    close_listeners: Mutex<Vec<CloseListener>>,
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
        if self.closed_emitted.swap(true, Ordering::SeqCst) {
            return;
        }
        let listeners = self.close_listeners.lock().unwrap().clone();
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

    /// Initiates a WebSocket close handshake.
    pub fn close(&self, code: Option<u16>, reason: Option<String>) {
        let prev = self.inner.ready_state.load(Ordering::SeqCst);
        if prev == WsReadyState::Closed as u8 || prev == WsReadyState::Closing as u8 {
            return;
        }
        self.inner
            .ready_state
            .store(WsReadyState::Closing as u8, Ordering::SeqCst);
        let close_reason = code.map(|c| CloseReason {
            code: CloseCode::from(c),
            description: reason,
        });
        let _ = self.inner.cmd_tx.send(WsCommand::Close(close_reason));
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
    pub fn on_close<F>(&self, listener: F)
    where
        F: Fn(Option<u16>, String) + Send + Sync + 'static,
    {
        if self.inner.closed_emitted.load(Ordering::SeqCst) {
            listener(None, String::new());
            return;
        }
        self.inner
            .close_listeners
            .lock()
            .unwrap()
            .push(Arc::new(listener));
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

type WsSetup = (
    mpsc::UnboundedReceiver<WsCommand>,
    oneshot::Sender<Result<ServerWebSocket, ServerError>>,
);

struct WsFrameService {
    inner: Arc<WsInner>,
    setup: Mutex<Option<WsSetup>>,
}

impl WsFrameService {
    fn ensure_started(&self, sink: &WsSink) {
        let Some((mut cmd_rx, ready_tx)) = self.setup.lock().unwrap().take() else {
            return;
        };
        let writer_sink = sink.clone();
        let writer_inner = Arc::clone(&self.inner);
        ntex::rt::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    WsCommand::Text(text) => {
                        let _ = writer_sink.send(Message::Text(text.into())).await;
                    }
                    WsCommand::Binary(data) => {
                        let _ = writer_sink
                            .send(Message::Binary(NtexBytes::from(data)))
                            .await;
                    }
                    WsCommand::Close(reason) => {
                        let _ = writer_sink.send(Message::Close(reason)).await;
                        writer_sink.io().close();
                        writer_inner.emit_close(None, String::new());
                        break;
                    }
                }
            }
        });
        let _ = ready_tx.send(Ok(ServerWebSocket {
            inner: Arc::clone(&self.inner),
        }));
    }
}

impl Service<WsSink, Frame> for WsFrameService {
    type Res = Option<Message>;
    type Error = std::io::Error;

    async fn ready(&self, ctx: Ctx<'_, Self, WsSink>) -> Result<(), Self::Error> {
        self.ensure_started(ctx.st());
        Ok(())
    }

    async fn call(
        &self,
        frame: Frame,
        ctx: Ctx<'_, Self, WsSink>,
    ) -> Result<Self::Res, Self::Error> {
        self.ensure_started(ctx.st());
        match frame {
            Frame::Text(bytes) => {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                self.inner.emit_message(WsMessage::Text(text));
                Ok(None)
            }
            Frame::Binary(bytes) => {
                self.inner.emit_message(WsMessage::Binary(bytes.to_vec()));
                Ok(None)
            }
            Frame::Ping(bytes) => Ok(Some(Message::Pong(bytes))),
            Frame::Pong(_) => Ok(None),
            Frame::Close(reason) => {
                let (code, desc) = match &reason {
                    Some(r) => {
                        let c: u16 = r.code.into();
                        (Some(c), r.description.clone().unwrap_or_default())
                    }
                    None => (None, String::new()),
                };
                self.inner.emit_close(code, desc);
                Ok(Some(Message::Close(reason)))
            }
            Frame::Continuation(_) => Ok(None),
        }
    }
}

/// Performs the WebSocket handshake via `ntex::web::ws::start` on the current `ntex` worker
/// thread and returns a `Send + Sync` [`ServerWebSocket`] handle once the handshake is live.
pub async fn accept_ntex_websocket(req: HttpRequest) -> Result<ServerWebSocket, ServerError> {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<WsCommand>();
    let (ready_tx, ready_rx) = oneshot::channel::<Result<ServerWebSocket, ServerError>>();

    let inner = Arc::new(WsInner {
        id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
        ready_state: AtomicU8::new(WsReadyState::Open as u8),
        closed_emitted: AtomicBool::new(false),
        cmd_tx,
        message_listeners: Mutex::new(Vec::new()),
        close_listeners: Mutex::new(Vec::new()),
        error_listeners: Mutex::new(Vec::new()),
    });

    let service = WsFrameService {
        inner: Arc::clone(&inner),
        setup: Mutex::new(Some((cmd_rx, ready_tx))),
    };

    let inner_done = Arc::clone(&inner);
    ntex::rt::spawn(async move {
        if let Err(err) = ws::start(&req, None, service).await {
            inner_done.emit_error(err.to_string());
        }
        inner_done.emit_close(None, String::new());
    });

    ready_rx
        .await
        .map_err(|_| ServerError::internal("websocket handshake failed"))?
}
