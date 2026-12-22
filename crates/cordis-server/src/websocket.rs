//! Runtime-neutral [`ServerWebSocket`] handle backed by `ntex::ws` and
//! pre-accept WebSocket upgrade rejection writer.

use std::cell::RefCell;
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::lock::lock;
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
use tokio::sync::{Notify, mpsc};

use crate::body::HttpResponseData;
use crate::error::{HttpError, ServerError, default_status_message};
pub use crate::http_util::is_valid_http_token;
use crate::http_util::{HOP_BY_HOP_HEADERS, collect_connection_tokens, sanitize_header_value};
use crate::protocol::{DEFAULT_WS_MAX_PAYLOAD, WsAcceptOptions};

static NEXT_WS_ID: AtomicU64 = AtomicU64::new(1);

pub const DEFAULT_WS_SEND_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_WS_RECV_QUEUE_CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WsRecvOverflowPolicy {
    #[default]
    CloseConnection,
    DropNewest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsConfig {
    pub max_payload: usize,
    pub heartbeat_interval_ms: Option<u64>,
    pub heartbeat_timeout_ms: Option<u64>,
    pub send_queue_capacity: usize,
    pub recv_queue_capacity: usize,
    pub recv_overflow_policy: WsRecvOverflowPolicy,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            max_payload: DEFAULT_WS_MAX_PAYLOAD,
            heartbeat_interval_ms: None,
            heartbeat_timeout_ms: None,
            send_queue_capacity: DEFAULT_WS_SEND_QUEUE_CAPACITY,
            recv_queue_capacity: DEFAULT_WS_RECV_QUEUE_CAPACITY,
            recv_overflow_policy: WsRecvOverflowPolicy::CloseConnection,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsSendError {
    Closed,
    QueueFull,
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
}

#[doc(hidden)]
pub enum WsDataCommand {
    Text(String),
    Binary(Vec<u8>),
}

#[doc(hidden)]
#[derive(Debug, PartialEq, Eq)]
pub enum WsControlCommand {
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

struct InboundState {
    listeners: Arc<[MessageListener]>,
    in_tx: Option<mpsc::Sender<WsMessage>>,
    draining: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundDelivery {
    Delivered,
    QueueFull,
    Closed,
}

fn invoke_message_listeners(listeners: &[MessageListener], msg: WsMessage) {
    let Some((last, rest)) = listeners.split_last() else {
        return;
    };
    for cb in rest {
        let _ = catch_unwind(AssertUnwindSafe(|| cb(msg.clone())));
    }
    let _ = catch_unwind(AssertUnwindSafe(|| last(msg)));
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
    inbound: Mutex<InboundState>,
    in_rx: tokio::sync::Mutex<mpsc::Receiver<WsMessage>>,
    close_state: Mutex<CloseState>,
    error_listeners: Mutex<Vec<ErrorListener>>,
}

impl WsInner {
    fn new_parts(
        protocol: Option<String>,
        send_cap: usize,
        recv_cap: usize,
        pong_received: bool,
    ) -> (
        Arc<Self>,
        mpsc::Receiver<WsDataCommand>,
        mpsc::UnboundedReceiver<WsControlCommand>,
    ) {
        let (data_tx, data_rx) = mpsc::channel(send_cap.max(1));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::channel(recv_cap.max(1));
        let inner = Arc::new(Self {
            id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
            protocol,
            ready_state: AtomicU8::new(WsReadyState::Open as u8),
            pong_received: AtomicBool::new(pong_received),
            pong_notify: Notify::new(),
            closed_notify: Notify::new(),
            data_tx,
            ctrl_tx,
            inbound: Mutex::new(InboundState {
                listeners: Arc::from([]),
                in_tx: Some(in_tx),
                draining: false,
            }),
            in_rx: tokio::sync::Mutex::new(in_rx),
            close_state: Mutex::new(CloseState {
                closed: None,
                listeners: Vec::new(),
            }),
            error_listeners: Mutex::new(Vec::new()),
        });
        (inner, data_rx, ctrl_rx)
    }

    fn deliver_inbound(&self, msg: WsMessage) -> InboundDelivery {
        let listeners = {
            let state = lock(&self.inbound);
            if !state.draining && !state.listeners.is_empty() {
                Some(Arc::clone(&state.listeners))
            } else {
                return match state.in_tx.as_ref() {
                    Some(tx) => match tx.try_send(msg) {
                        Ok(()) => InboundDelivery::Delivered,
                        Err(mpsc::error::TrySendError::Full(_)) => InboundDelivery::QueueFull,
                        Err(mpsc::error::TrySendError::Closed(_)) => InboundDelivery::Closed,
                    },
                    None => InboundDelivery::Closed,
                };
            }
        };
        if let Some(listeners) = listeners {
            invoke_message_listeners(&listeners, msg);
        }
        InboundDelivery::Delivered
    }

    fn emit_message(&self, msg: WsMessage) {
        let listeners = {
            let state = lock(&self.inbound);
            if state.draining || state.listeners.is_empty() {
                return;
            }
            Arc::clone(&state.listeners)
        };
        invoke_message_listeners(&listeners, msg);
    }

    fn close_inbound(&self) {
        let _ = lock(&self.inbound).in_tx.take();
    }

    fn emit_close(&self, code: Option<u16>, reason: String) {
        self.ready_state
            .store(WsReadyState::Closed as u8, Ordering::SeqCst);
        self.close_inbound();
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
            let _ = catch_unwind(AssertUnwindSafe(|| cb(code, reason.clone())));
        }
    }

    fn emit_error(&self, err: String) {
        for cb in lock(&self.error_listeners).clone() {
            let _ = catch_unwind(AssertUnwindSafe(|| cb(err.clone())));
        }
    }

    fn record_pong(&self) {
        self.pong_received.store(true, Ordering::SeqCst);
        self.pong_notify.notify_waiters();
    }
}

#[derive(Clone)]
pub struct ServerWebSocket {
    inner: Arc<WsInner>,
}

impl ServerWebSocket {
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    pub fn protocol(&self) -> Option<&str> {
        self.inner.protocol.as_deref()
    }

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

    pub fn try_send_text(&self, text: impl Into<String>) -> Result<(), WsSendError> {
        self.try_send_data(WsDataCommand::Text(text.into()))
    }

    pub fn try_send_binary(&self, data: impl Into<Vec<u8>>) -> Result<(), WsSendError> {
        self.try_send_data(WsDataCommand::Binary(data.into()))
    }

    pub fn send_text(&self, text: impl Into<String>) {
        let _ = self.try_send_text(text);
    }

    pub fn send_binary(&self, data: impl Into<Vec<u8>>) {
        let _ = self.try_send_binary(data);
    }

    pub fn send(&self, msg: WsMessage) {
        match msg {
            WsMessage::Text(t) => self.send_text(t),
            WsMessage::Binary(b) => self.send_binary(b),
        }
    }

    async fn send_data_async(&self, cmd: WsDataCommand) -> Result<(), WsSendError> {
        let notified = self.inner.closed_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.ready_state() != WsReadyState::Open {
            return Err(WsSendError::Closed);
        }
        tokio::select! {
            biased;
            _ = &mut notified => Err(WsSendError::Closed),
            res = self.inner.data_tx.send(cmd) => res.map_err(|_| WsSendError::Closed),
        }
    }

    pub async fn send_async(&self, msg: WsMessage) -> Result<(), WsSendError> {
        let cmd = match msg {
            WsMessage::Text(t) => WsDataCommand::Text(t),
            WsMessage::Binary(b) => WsDataCommand::Binary(b),
        };
        self.send_data_async(cmd).await
    }

    pub async fn send_text_async(&self, text: impl Into<String>) -> Result<(), WsSendError> {
        self.send_data_async(WsDataCommand::Text(text.into())).await
    }

    pub async fn send_binary_async(&self, data: impl Into<Vec<u8>>) -> Result<(), WsSendError> {
        self.send_data_async(WsDataCommand::Binary(data.into()))
            .await
    }

    pub async fn recv(&self) -> Option<WsMessage> {
        self.inner.in_rx.lock().await.recv().await
    }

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

    pub fn terminate(&self) {
        if self
            .inner
            .ready_state
            .swap(WsReadyState::Closed as u8, Ordering::SeqCst)
            == WsReadyState::Closed as u8
        {
            return;
        }
        self.inner.closed_notify.notify_waiters();
        let _ = self.inner.ctrl_tx.send(WsControlCommand::Terminate);
    }

    pub fn on_message<F>(&self, listener: F)
    where
        F: Fn(WsMessage) + Send + Sync + 'static,
    {
        let mut drained = Vec::new();
        let mut listeners = {
            let mut state = lock(&self.inner.inbound);
            let was_empty = state.listeners.is_empty();
            let mut next = Vec::with_capacity(state.listeners.len() + 1);
            next.extend(state.listeners.iter().cloned());
            next.push(Arc::new(listener));
            state.listeners = Arc::from(next);
            if !was_empty {
                return;
            }
            if let Ok(mut rx) = self.inner.in_rx.try_lock() {
                while let Ok(msg) = rx.try_recv() {
                    drained.push(msg);
                }
            }
            if drained.is_empty() {
                return;
            }
            state.draining = true;
            Arc::clone(&state.listeners)
        };
        loop {
            for msg in drained.drain(..) {
                invoke_message_listeners(&listeners, msg);
            }
            let mut state = lock(&self.inner.inbound);
            if let Ok(mut rx) = self.inner.in_rx.try_lock() {
                while let Ok(msg) = rx.try_recv() {
                    drained.push(msg);
                }
            }
            if drained.is_empty() {
                state.draining = false;
                return;
            }
            listeners = Arc::clone(&state.listeners);
        }
    }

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
            let _ = catch_unwind(AssertUnwindSafe(|| listener(code, reason)));
        }
    }

    pub fn on_error<F>(&self, listener: F)
    where
        F: Fn(String) + Send + Sync + 'static,
    {
        lock(&self.inner.error_listeners).push(Arc::new(listener));
    }

    #[doc(hidden)]
    pub fn new_for_test() -> Self {
        Self::new_for_test_with_channels(DEFAULT_WS_SEND_QUEUE_CAPACITY).0
    }

    #[doc(hidden)]
    pub fn new_for_test_with_channels(
        capacity: usize,
    ) -> (
        Self,
        mpsc::Receiver<WsDataCommand>,
        mpsc::UnboundedReceiver<WsControlCommand>,
    ) {
        let (inner, data_rx, ctrl_rx) =
            WsInner::new_parts(None, capacity, DEFAULT_WS_RECV_QUEUE_CAPACITY, false);
        (Self { inner }, data_rx, ctrl_rx)
    }

    #[doc(hidden)]
    pub fn send_control(&self, cmd: WsControlCommand) -> bool {
        self.inner.ctrl_tx.send(cmd).is_ok()
    }

    #[doc(hidden)]
    pub fn emit_message(&self, msg: WsMessage) {
        self.inner.emit_message(msg);
    }

    #[doc(hidden)]
    pub fn emit_close(&self, code: Option<u16>, reason: String) {
        self.inner.emit_close(code, reason);
    }

    #[doc(hidden)]
    pub fn emit_error(&self, err: String) {
        self.inner.emit_error(err);
    }

    #[doc(hidden)]
    pub fn closed_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.inner.closed_notify.notified()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsAssembleError {
    PayloadTooLarge,
}

#[derive(Debug)]
struct ContinuationBuf {
    is_text: bool,
    buf: Vec<u8>,
}

#[derive(Debug)]
pub struct WsMessageAssembler {
    max_payload: usize,
    continuation: Option<ContinuationBuf>,
}

impl WsMessageAssembler {
    pub fn new(max_payload: usize) -> Self {
        Self {
            max_payload,
            continuation: None,
        }
    }

    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    pub fn reset(&mut self) {
        self.continuation = None;
    }

    #[inline]
    fn exceeds_limit(&self, size: usize) -> bool {
        self.max_payload > 0 && size > self.max_payload
    }

    pub fn push_text(&mut self, bytes: &[u8]) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        let text = std::str::from_utf8(bytes)
            .map(str::to_owned)
            .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned());
        Ok(WsMessage::Text(text))
    }

    pub fn push_text_bytes(&mut self, bytes: NtexBytes) -> Result<WsMessage, WsAssembleError> {
        self.push_text(&bytes)
    }

    pub fn push_binary(&mut self, bytes: &[u8]) -> Result<WsMessage, WsAssembleError> {
        if self.exceeds_limit(bytes.len()) {
            self.reset();
            return Err(WsAssembleError::PayloadTooLarge);
        }
        Ok(WsMessage::Binary(bytes.to_vec()))
    }

    pub fn push_binary_bytes(&mut self, bytes: NtexBytes) -> Result<WsMessage, WsAssembleError> {
        self.push_binary(&bytes)
    }

    pub fn push_continuation(&mut self, item: Item) -> Result<Option<WsMessage>, WsAssembleError> {
        match item {
            Item::FirstText(ref b) | Item::FirstBinary(ref b) => {
                let is_text = matches!(item, Item::FirstText(_));
                if self.exceeds_limit(b.len()) {
                    self.reset();
                    return Err(WsAssembleError::PayloadTooLarge);
                }
                self.continuation = Some(ContinuationBuf {
                    is_text,
                    buf: b.to_vec(),
                });
                Ok(None)
            }
            Item::Continue(b) => {
                let max = self.max_payload;
                if let Some(cont) = self.continuation.as_mut() {
                    if max > 0 && cont.buf.len().saturating_add(b.len()) > max {
                        self.reset();
                        return Err(WsAssembleError::PayloadTooLarge);
                    }
                    cont.buf.extend_from_slice(&b);
                }
                Ok(None)
            }
            Item::Last(b) => {
                if let Some(mut cont) = self.continuation.take() {
                    if self.exceeds_limit(cont.buf.len().saturating_add(b.len())) {
                        return Err(WsAssembleError::PayloadTooLarge);
                    }
                    cont.buf.extend_from_slice(&b);
                    let msg = if cont.is_text {
                        let text = String::from_utf8(cont.buf)
                            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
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

const RESERVED_WS_HANDSHAKE_HEADERS: &[&str] = &[
    "content-length",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "sec-websocket-key",
    "sec-websocket-protocol",
    "sec-websocket-version",
];

fn clean_header_name(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect::<String>()
        .trim()
        .to_owned()
}

pub fn sanitize_ws_accept_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut blocked: HashSet<String> = HOP_BY_HOP_HEADERS
        .iter()
        .chain(RESERVED_WS_HANDSHAKE_HEADERS.iter())
        .map(|s| (*s).to_owned())
        .collect();
    for (raw_name, raw_value) in headers {
        if clean_header_name(raw_name).eq_ignore_ascii_case("connection") {
            collect_connection_tokens(raw_value, &mut blocked);
        }
    }
    headers
        .iter()
        .filter_map(|(raw_name, raw_value)| {
            let name = clean_header_name(raw_name);
            if !is_valid_http_token(&name) || blocked.contains(&name.to_ascii_lowercase()) {
                return None;
            }
            Some((name, sanitize_header_value(raw_value).into_owned()))
        })
        .collect()
}

pub fn format_upgrade_rejection(response: &HttpResponseData) -> Vec<u8> {
    let status = response.status;
    let raw_status_text = if response.status_text.is_empty() {
        default_status_message(status)
    } else {
        response.status_text.as_str()
    };
    let status_text = sanitize_header_value(raw_status_text);
    let mut lines = vec![if status_text.is_empty() {
        format!("HTTP/1.1 {status}")
    } else {
        format!("HTTP/1.1 {status} {status_text}")
    }];
    let mut blocked: HashSet<String> = HOP_BY_HOP_HEADERS.iter().map(|s| (*s).to_owned()).collect();
    blocked.insert("content-length".to_owned());
    if let Some(conn) = response.headers.get("connection") {
        collect_connection_tokens(&conn, &mut blocked);
    }
    for (raw_name, raw_value) in response.headers.iter() {
        let name = clean_header_name(raw_name);
        if !is_valid_http_token(&name) || blocked.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        lines.push(format!("{name}: {}", sanitize_header_value(raw_value)));
    }
    lines.push(format!("content-length: {}", response.body.len()));
    lines.push("connection: close".to_owned());
    let mut out = (lines.join("\r\n") + "\r\n\r\n").into_bytes();
    out.extend_from_slice(&response.body);
    out
}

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

struct WsFrameService {
    inner: Arc<WsInner>,
    assembler: RefCell<WsMessageAssembler>,
    recv_overflow_policy: WsRecvOverflowPolicy,
}

impl Drop for WsFrameService {
    fn drop(&mut self) {
        self.inner.close_inbound();
    }
}

impl WsFrameService {
    fn close_with_error(
        &self,
        conn: &WsConnState,
        code: CloseCode,
        num: u16,
        err: &str,
        desc: &str,
    ) -> Option<Message> {
        self.assembler.borrow_mut().reset();
        self.inner.emit_error(err.to_owned());
        if !conn.codec.is_closed() {
            let reason = CloseReason {
                code,
                description: Some(desc.to_owned()),
            };
            let _ = conn.io.encode(Message::Close(Some(reason)), &conn.codec);
        }
        conn.io.close();
        self.inner.emit_close(Some(num), desc.to_owned());
        None
    }

    fn reject_oversized(&self, conn: &WsConnState) -> Option<Message> {
        self.close_with_error(
            conn,
            CloseCode::Size,
            1009,
            "WebSocket payload too big",
            "Message too big",
        )
    }

    fn deliver_message(&self, msg: WsMessage, conn: &WsConnState) -> Option<Message> {
        if self.inner.ready_state.load(Ordering::SeqCst) != WsReadyState::Open as u8 {
            return None;
        }
        match self.inner.deliver_inbound(msg) {
            InboundDelivery::Delivered | InboundDelivery::Closed => None,
            InboundDelivery::QueueFull => match self.recv_overflow_policy {
                WsRecvOverflowPolicy::CloseConnection => self.close_with_error(
                    conn,
                    CloseCode::Policy,
                    1008,
                    "WebSocket receive queue overflow",
                    "WebSocket receive queue overflow",
                ),
                WsRecvOverflowPolicy::DropNewest => {
                    self.inner.emit_error(
                        "WebSocket receive queue overflow (dropping newest message)".to_owned(),
                    );
                    None
                }
            },
        }
    }

    fn handle_frame(
        &self,
        frame: Frame,
        conn: &WsConnState,
    ) -> Result<Option<Message>, std::io::Error> {
        match frame {
            Frame::Text(b) => {
                let res = self.assembler.borrow_mut().push_text_bytes(b);
                match res {
                    Ok(msg) => Ok(self.deliver_message(msg, conn)),
                    Err(WsAssembleError::PayloadTooLarge) => Ok(self.reject_oversized(conn)),
                }
            }
            Frame::Binary(b) => {
                let res = self.assembler.borrow_mut().push_binary_bytes(b);
                match res {
                    Ok(msg) => Ok(self.deliver_message(msg, conn)),
                    Err(WsAssembleError::PayloadTooLarge) => Ok(self.reject_oversized(conn)),
                }
            }
            Frame::Continuation(item) => {
                let res = self.assembler.borrow_mut().push_continuation(item);
                match res {
                    Ok(Some(msg)) => Ok(self.deliver_message(msg, conn)),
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
                    Some(r) => (
                        Some(r.code.into()),
                        r.description.clone().unwrap_or_default(),
                    ),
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
                Ok((!conn.codec.is_closed()).then_some(Message::Close(reply_reason)))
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
                let (code, num, desc) = match err {
                    ProtocolError::Overflow => (CloseCode::Size, 1009, "Message too big"),
                    _ => (CloseCode::Protocol, 1002, "Protocol error"),
                };
                Ok(self.close_with_error(conn, code, num, &err.to_string(), desc))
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

fn encode_data(io: &IoRef, codec: &WsCodec, cmd: WsDataCommand) {
    let msg = match cmd {
        WsDataCommand::Text(t) => Message::Text(t.into()),
        WsDataCommand::Binary(b) => Message::Binary(NtexBytes::from(b)),
    };
    let _ = io.encode(msg, codec);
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
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(WsControlCommand::Ping) => {
                        if !codec.is_closed() {
                            let _ = io.encode(Message::Ping(NtexBytes::new()), &codec);
                        }
                    }
                    Some(WsControlCommand::Close(code, reason)) => {
                        while let Ok(data) = data_rx.try_recv() {
                            if codec.is_closed() {
                                break;
                            }
                            encode_data(&io, &codec, data);
                        }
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
                },
                data = data_rx.recv() => match data {
                    Some(cmd) => encode_data(&io, &codec, cmd),
                    None => break,
                },
            }
        }
    });
}

struct HeartbeatTaskGuard(Option<Arc<AtomicUsize>>);

impl HeartbeatTaskGuard {
    fn new(counter: Option<Arc<AtomicUsize>>) -> Self {
        if let Some(ref c) = counter {
            c.fetch_add(1, Ordering::SeqCst);
        }
        Self(counter)
    }
}

impl Drop for HeartbeatTaskGuard {
    fn drop(&mut self) {
        if let Some(ref c) = self.0 {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[doc(hidden)]
pub struct CloseOnDrop<D: 'static> {
    io: IoRef,
    codec: WsCodec,
    inner: Arc<WsInner>,
    io_owner: Option<D>,
    armed: bool,
}

impl<D: 'static> CloseOnDrop<D> {
    fn new(io: IoRef, codec: WsCodec, inner: Arc<WsInner>, io_owner: D) -> Self {
        Self {
            io,
            codec,
            inner,
            io_owner: Some(io_owner),
            armed: true,
        }
    }

    #[doc(hidden)]
    pub fn for_socket(io: IoRef, codec: WsCodec, ws: &ServerWebSocket, io_owner: D) -> Self {
        Self::new(io, codec, Arc::clone(&ws.inner), io_owner)
    }

    #[doc(hidden)]
    pub fn owner_mut(&mut self) -> Option<&mut D> {
        self.io_owner.as_mut()
    }

    #[doc(hidden)]
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<D: 'static> Drop for CloseOnDrop<D> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if !self.codec.is_closed() {
            let reason = CloseReason {
                code: CloseCode::Error,
                description: Some("Internal server error".to_owned()),
            };
            let _ = self.io.encode(Message::Close(Some(reason)), &self.codec);
        }
        self.io.close();
        self.inner
            .emit_close(Some(1011), "Internal server error".to_owned());

        if !self.io.is_closed()
            && let Some(io_owner) = self.io_owner.take()
        {
            let io = self.io.clone();
            let cfg_timeout = io.cfg().shutdown_timeout();
            let drain_timeout = if cfg_timeout == Seconds::ZERO {
                Seconds(5)
            } else {
                cfg_timeout
            };
            let _ = catch_unwind(AssertUnwindSafe(move || {
                ntex::rt::spawn(async move {
                    let _io_owner = io_owner;
                    let _ = ntex::time::timeout(drain_timeout, io.on_disconnect()).await;
                });
            }));
        }
    }
}

async fn wait_shutdown(sd: Option<&Notify>) {
    match sd {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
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
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = inner.closed_notify.notified() => break,
                _ = wait_shutdown(shutdown.as_deref()) => break,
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
                tokio::select! {
                    _ = inner.pong_notify.notified() => {
                        if inner.pong_received.load(Ordering::SeqCst) {
                            got_pong = true;
                            break;
                        }
                    }
                    _ = inner.closed_notify.notified() => return,
                    _ = wait_shutdown(shutdown.as_deref()) => return,
                    _ = &mut deadline => break,
                }
            }
            if !got_pong && ws.ready_state() == WsReadyState::Open {
                ws.terminate();
                break;
            }
        }
    });
}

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
            if let Some((io, _)) = req.head().take_io() {
                write_upgrade_rejection(io, &HttpResponseData::empty(400)).await;
            }
            return Err(HttpError::new(400, Some(err.to_string())).into());
        }
    };

    let negotiated_protocol = if let Some(ref proto) = options.protocol {
        if !is_valid_http_token(proto) || !ws::subprotocols(&req).any(|offered| offered == proto) {
            if let Some((io, _)) = req.head().take_io() {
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

    let (inner, data_rx, ctrl_rx) = WsInner::new_parts(
        negotiated_protocol,
        config.send_queue_capacity,
        config.recv_queue_capacity,
        true,
    );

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
        recv_overflow_policy: config.recv_overflow_policy,
    };
    let conn_state = WsConnState {
        io: io_ref.clone(),
        codec: ws_codec.clone(),
    };

    let dispatcher = Dispatcher::new(io, ws_codec.clone(), Pipeline::new(conn_state, service))
        .max_inflight(1)
        .keepalive_timeout(Seconds::ZERO)
        .skip_first_frame_timeout();
    let close_guard = CloseOnDrop::new(io_ref, ws_codec, Arc::clone(&inner), dispatcher);
    let inner_done = Arc::clone(&inner);
    ntex::rt::spawn(async move {
        let mut guard = close_guard;
        if let Some(dispatcher) = guard.owner_mut() {
            let _ = dispatcher.await;
        }
        guard.disarm();
        inner_done.emit_close(None, String::new());
    });

    Ok(ws_handle)
}
