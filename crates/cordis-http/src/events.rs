//! Typed `cordis-core` [`EventKey`] definitions for `http/fetch` and `http/websocket`,
//! plus cooperative `AbortController` / `AbortSignal` and `ClientWebSocket` abstractions.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::{
    AbortController as CoreAbortController, AbortSignal as CoreAbortSignal, AbortedReasonFuture,
    AsyncCascadeMode, CascadeMode, EventKey,
};
use url::Url;

use crate::body::{HttpResponse, RequestBody};
use crate::config::{HttpConfig, HttpHeaders, ProxyDescriptor, RedirectMode};
use crate::error::HttpError;

type CloseListener = Box<dyn FnOnce() + Send + 'static>;
pub type WsRecvFuture = Pin<Box<dyn Future<Output = Option<Result<WsMessage, HttpError>>> + Send>>;

/// Controller that can cancel an associated [`AbortSignal`], backed by `cordis-core`.
#[derive(Clone, Default, Debug)]
pub struct AbortController {
    inner: CoreAbortController,
}

impl AbortController {
    /// Creates a new [`AbortController`].
    pub fn new() -> Self {
        Self {
            inner: CoreAbortController::new(),
        }
    }

    /// Returns an [`AbortSignal`] linked to this controller.
    pub fn signal(&self) -> AbortSignal {
        AbortSignal {
            inner: self.inner.signal(),
        }
    }

    /// Aborts the signal with `reason` and wakes all awaiting futures and listeners.
    pub fn abort(&self, reason: impl Into<String>) {
        self.inner.abort_with_reason(reason);
    }
}

/// Read-only cancellation signal passed in [`FetchInit`] and [`crate::RequestConfig`],
/// backed by [`cordis_core::AbortSignal`].
#[derive(Clone)]
pub struct AbortSignal {
    inner: CoreAbortSignal,
}

impl From<CoreAbortSignal> for AbortSignal {
    fn from(inner: CoreAbortSignal) -> Self {
        Self { inner }
    }
}

impl fmt::Debug for AbortSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AbortSignal")
            .field("aborted", &self.is_aborted())
            .finish()
    }
}

impl AbortSignal {
    /// Returns `true` if the signal has been aborted.
    pub fn is_aborted(&self) -> bool {
        self.inner.is_aborted()
    }

    /// Returns the abort reason string, if aborted.
    pub fn reason(&self) -> Option<String> {
        self.inner.reason()
    }

    /// Registers a one-shot callback invoked immediately if already aborted, or when aborted.
    pub fn on_abort<F>(&self, cb: F)
    where
        F: FnOnce(&str) + Send + 'static,
    {
        self.inner.on_abort_with_reason(cb);
    }

    /// Returns a future that resolves with the abort reason when this signal is aborted.
    pub fn cancelled(&self) -> AbortFuture {
        self.inner.aborted_with_reason()
    }
}

/// Future resolving when an [`AbortSignal`] fires.
pub type AbortFuture = AbortedReasonFuture;

/// Outgoing HTTP request parameters passed through `http/fetch` cascade listeners and transports.
#[derive(Clone)]
pub struct FetchInit {
    pub method: String,
    pub headers: HttpHeaders,
    pub body: RequestBody,
    pub keep_alive: Option<bool>,
    pub redirect: RedirectMode,
    pub max_redirects: Option<usize>,
    pub connect_timeout: Option<u64>,
    pub headers_timeout: Option<u64>,
    pub body_timeout: Option<u64>,
    pub signal: Option<AbortSignal>,
    pub proxy: Option<ProxyDescriptor>,
}

/// Outgoing WebSocket handshake parameters passed through `http/websocket` cascade listeners and transports.
#[derive(Clone, Default)]
pub struct WebSocketInit {
    pub headers: HttpHeaders,
    pub protocols: Vec<String>,
    pub proxy: Option<ProxyDescriptor>,
    pub timeout: Option<u64>,
}

/// Payload for the `http/fetch` async cascade event.
pub struct HttpFetchPayload {
    pub url: Url,
    pub init: Mutex<FetchInit>,
    pub config: HttpConfig,
}

impl HttpFetchPayload {
    /// Reads a snapshot of the current [`FetchInit`].
    pub fn init(&self) -> FetchInit {
        self.init.lock().unwrap().clone()
    }
}

/// Cascade event dispatched around outgoing HTTP requests (`"http/fetch"`).
pub struct HttpFetchEvent;

impl EventKey for HttpFetchEvent {
    const NAME: &'static str = "http/fetch";
    type Mode = AsyncCascadeMode;
    type Payload = HttpFetchPayload;
    type Output = Result<HttpResponse, HttpError>;
}

/// WebSocket message exchanged over a [`ClientWebSocket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close { code: u16, reason: String },
}

/// Backend operations implemented by a live or mock WebSocket connection.
pub trait WsHandleBackend: Send + Sync + 'static {
    fn send(&self, msg: WsMessage) -> Result<(), HttpError>;
    fn close(&self, code: u16, reason: &str);
    fn is_closed(&self) -> bool;
    fn close_info(&self) -> Option<(u16, String)>;
    fn recv_box(&self) -> WsRecvFuture;
}

/// Context-scoped WebSocket client handle returned by `Http::ws()`.
#[derive(Clone)]
pub struct ClientWebSocket {
    backend: Arc<dyn WsHandleBackend>,
    on_close: Arc<Mutex<Vec<CloseListener>>>,
}

impl fmt::Debug for ClientWebSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientWebSocket")
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl ClientWebSocket {
    /// Wraps a [`WsHandleBackend`] in a [`ClientWebSocket`].
    pub fn from_backend(backend: Arc<dyn WsHandleBackend>) -> Self {
        Self {
            backend,
            on_close: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Creates a mock/in-memory [`ClientWebSocket`] for testing `http/websocket` listeners.
    pub fn mock() -> Self {
        Self::from_backend(Arc::new(MockWsBackend::default()))
    }

    /// Sends a WebSocket message.
    pub fn send(&self, msg: WsMessage) -> Result<(), HttpError> {
        self.backend.send(msg)
    }

    /// Receives the next WebSocket message, or `None` when closed.
    pub async fn recv(&self) -> Option<Result<WsMessage, HttpError>> {
        self.backend.recv_box().await
    }

    /// Closes the WebSocket connection with `code` and `reason` (idempotent).
    pub fn close(&self, code: u16, reason: &str) {
        self.backend.close(code, reason);
        let callbacks = std::mem::take(&mut *self.on_close.lock().unwrap());
        for cb in callbacks {
            cb();
        }
    }

    /// Returns `true` if the WebSocket has been closed.
    pub fn is_closed(&self) -> bool {
        self.backend.is_closed()
    }

    /// Returns the close `(code, reason)` if closed.
    pub fn close_info(&self) -> Option<(u16, String)> {
        self.backend.close_info()
    }

    /// Registers a callback invoked when this WebSocket closes.
    pub fn add_close_listener<F>(&self, cb: F)
    where
        F: FnOnce() + Send + 'static,
    {
        if self.is_closed() {
            cb();
            return;
        }
        self.on_close.lock().unwrap().push(Box::new(cb));
    }
}

#[derive(Default)]
struct MockWsBackend {
    closed: AtomicBool,
    close_info: Mutex<Option<(u16, String)>>,
}

impl WsHandleBackend for MockWsBackend {
    fn send(&self, _msg: WsMessage) -> Result<(), HttpError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(HttpError::config_error("WebSocket is closed"));
        }
        Ok(())
    }

    fn close(&self, code: u16, reason: &str) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            *self.close_info.lock().unwrap() = Some((code, reason.to_owned()));
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn close_info(&self) -> Option<(u16, String)> {
        self.close_info.lock().unwrap().clone()
    }

    fn recv_box(
        &self,
    ) -> Pin<Box<dyn Future<Output = Option<Result<WsMessage, HttpError>>> + Send>> {
        Box::pin(async { None })
    }
}

/// Payload for the `http/websocket` synchronous cascade event.
pub struct HttpWebSocketPayload {
    pub url: Url,
    pub init: Mutex<WebSocketInit>,
    pub config: HttpConfig,
}

impl HttpWebSocketPayload {
    /// Reads a snapshot of the current [`WebSocketInit`].
    pub fn init(&self) -> WebSocketInit {
        self.init.lock().unwrap().clone()
    }
}

/// Cascade event dispatched around outgoing WebSocket connections (`"http/websocket"`).
pub struct HttpWebSocketEvent;

impl EventKey for HttpWebSocketEvent {
    const NAME: &'static str = "http/websocket";
    type Mode = CascadeMode;
    type Payload = HttpWebSocketPayload;
    type Output = Result<ClientWebSocket, HttpError>;
}
