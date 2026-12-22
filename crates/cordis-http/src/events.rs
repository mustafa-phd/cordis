//! Typed `cordis-core` [`EventKey`] definitions for `http/fetch` and `http/websocket`,
//! plus cooperative `AbortController` / `AbortSignal` and `ClientWebSocket` abstractions.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub use cordis_core::AbortSubscription;
use cordis_core::lock::lock;
use cordis_core::{
    AbortController as CoreAbortController, AbortSignal as CoreAbortSignal, AbortedReasonFuture,
    AsyncCascadeMode, CascadeMode, EventKey,
};
use url::Url;

use crate::body::{HttpResponse, RequestBody};
use crate::config::{HttpConfig, HttpHeaders, ProxyDescriptor, RedirectMode};
use crate::error::HttpError;
use crate::tls::HttpTlsConfig;

type CloseListener = Box<dyn FnOnce() + Send + 'static>;
pub type WsRecvFuture = Pin<Box<dyn Future<Output = Option<Result<WsMessage, HttpError>>> + Send>>;
pub type WsReadyFuture = Pin<Box<dyn Future<Output = Result<WsOpenInfo, HttpError>> + Send>>;
pub type AbortFuture = AbortedReasonFuture;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsOpenInfo {
    pub protocol: Option<String>,
}

#[derive(Clone, Default, Debug)]
pub struct AbortController {
    inner: CoreAbortController,
}

impl AbortController {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn signal(&self) -> AbortSignal {
        AbortSignal {
            inner: self.inner.signal(),
        }
    }
    pub fn abort(&self, reason: impl Into<String>) {
        self.inner.abort_with_reason(reason);
    }
}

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
    pub fn is_aborted(&self) -> bool {
        self.inner.is_aborted()
    }
    pub fn reason(&self) -> Option<String> {
        self.inner.reason()
    }
    pub fn listener_count(&self) -> usize {
        self.inner.listener_count()
    }
    pub fn on_abort_scoped<F: FnOnce(&str) + Send + 'static>(&self, cb: F) -> AbortSubscription {
        self.inner.on_abort_with_reason_scoped(cb)
    }
    pub fn on_abort<F: FnOnce(&str) + Send + 'static>(&self, cb: F) {
        self.inner.on_abort_with_reason(cb);
    }
    pub fn cancelled(&self) -> AbortFuture {
        self.inner.aborted_with_reason()
    }
}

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
    pub pinned_addrs: Option<Vec<SocketAddr>>,
    pub block_private_ips: bool,
    pub allow_loopback: bool,
    pub tls: Option<Arc<HttpTlsConfig>>,
}

#[derive(Clone, Default)]
pub struct WebSocketInit {
    pub headers: HttpHeaders,
    pub protocols: Vec<String>,
    pub proxy: Option<ProxyDescriptor>,
    pub timeout: Option<u64>,
    pub max_payload: Option<usize>,
    pub channel_capacity: Option<usize>,
    pub pinned_addrs: Option<Vec<SocketAddr>>,
    pub block_private_ips: bool,
    pub tls: Option<Arc<HttpTlsConfig>>,
}

pub struct HttpFetchPayload {
    pub url: Url,
    pub init: Mutex<FetchInit>,
    pub config: HttpConfig,
}

impl HttpFetchPayload {
    pub fn init(&self) -> FetchInit {
        lock(&self.init).clone()
    }
}

pub struct HttpFetchEvent;

impl EventKey for HttpFetchEvent {
    const NAME: &'static str = "http/fetch";
    type Mode = AsyncCascadeMode;
    type Payload = HttpFetchPayload;
    type Output = Result<HttpResponse, HttpError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close { code: u16, reason: String },
}

pub trait WsHandleBackend: Send + Sync + 'static {
    fn send(&self, msg: WsMessage) -> Result<(), HttpError>;
    fn close(&self, code: u16, reason: &str);
    fn is_closed(&self) -> bool;
    fn close_info(&self) -> Option<(u16, String)>;
    fn recv_box(&self) -> WsRecvFuture;
    fn ready_box(&self) -> WsReadyFuture {
        Box::pin(async { Ok(WsOpenInfo::default()) })
    }
}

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
    pub fn from_backend(backend: Arc<dyn WsHandleBackend>) -> Self {
        Self {
            backend,
            on_close: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn mock() -> Self {
        Self::from_backend(Arc::new(MockWsBackend::default()))
    }

    pub async fn ready(&self) -> Result<WsOpenInfo, HttpError> {
        self.backend.ready_box().await
    }

    pub fn send(&self, msg: WsMessage) -> Result<(), HttpError> {
        self.backend.send(msg)
    }

    pub async fn recv(&self) -> Option<Result<WsMessage, HttpError>> {
        self.backend.recv_box().await
    }

    pub fn close(&self, code: u16, reason: &str) {
        self.backend.close(code, reason);
        let callbacks = std::mem::take(&mut *lock(&self.on_close));
        for cb in callbacks {
            cb();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.backend.is_closed()
    }

    pub fn close_info(&self) -> Option<(u16, String)> {
        self.backend.close_info()
    }

    pub fn add_close_listener<F: FnOnce() + Send + 'static>(&self, cb: F) {
        if self.is_closed() {
            cb();
        } else {
            lock(&self.on_close).push(Box::new(cb));
        }
    }
}

#[derive(Default)]
struct MockWsBackend {
    closed: AtomicBool,
    close_info: Mutex<Option<(u16, String)>>,
}

impl WsHandleBackend for MockWsBackend {
    fn send(&self, _: WsMessage) -> Result<(), HttpError> {
        if self.closed.load(Ordering::SeqCst) {
            Err(HttpError::config_error("WebSocket is closed"))
        } else {
            Ok(())
        }
    }
    fn close(&self, code: u16, reason: &str) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            *lock(&self.close_info) = Some((code, reason.to_owned()));
        }
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    fn close_info(&self) -> Option<(u16, String)> {
        lock(&self.close_info).clone()
    }
    fn recv_box(&self) -> WsRecvFuture {
        Box::pin(async { None })
    }
}

pub struct HttpWebSocketPayload {
    pub url: Url,
    pub init: Mutex<WebSocketInit>,
    pub config: HttpConfig,
}

impl HttpWebSocketPayload {
    pub fn init(&self) -> WebSocketInit {
        lock(&self.init).clone()
    }
}

pub struct HttpWebSocketEvent;

impl EventKey for HttpWebSocketEvent {
    const NAME: &'static str = "http/websocket";
    type Mode = CascadeMode;
    type Payload = HttpWebSocketPayload;
    type Output = Result<ClientWebSocket, HttpError>;
}
