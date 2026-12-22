use cordis_core::lock::lock;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, mpsc};

use crate::protocol::DEFAULT_WS_MAX_PAYLOAD;

pub(super) static NEXT_WS_ID: AtomicU64 = AtomicU64::new(1);

/// Default bounded outbound data queue capacity per WebSocket connection.
pub const DEFAULT_WS_SEND_QUEUE_CAPACITY: usize = 256;

/// Default bounded inbound message queue capacity per WebSocket connection.
pub const DEFAULT_WS_RECV_QUEUE_CAPACITY: usize = 256;

/// Policy applied when the bounded inbound WebSocket receive queue is full.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WsRecvOverflowPolicy {
    /// Emit an inbound overflow error, send a clean RFC 6455 close frame, and close the socket.
    #[default]
    CloseConnection,
    /// Emit an inbound overflow error and drop the newest incoming message while keeping control
    /// frames (`Ping`, `Pong`, `Close`) flowing.
    DropNewest,
}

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
    /// Bounded inbound message queue capacity per connection (`0` clamps to `1`).
    /// Defaults to [`DEFAULT_WS_RECV_QUEUE_CAPACITY`] (`256`).
    pub recv_queue_capacity: usize,
    /// Policy applied when the bounded inbound message queue is full.
    /// Defaults to [`WsRecvOverflowPolicy::CloseConnection`].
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

/// Error returned by [`ServerWebSocket::try_send_text`], [`ServerWebSocket::try_send_binary`],
/// [`ServerWebSocket::send_async`], [`ServerWebSocket::send_text_async`], and
/// [`ServerWebSocket::send_binary_async`].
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

pub(super) struct CloseState {
    pub(super) closed: Option<(Option<u16>, String)>,
    pub(super) listeners: Vec<CloseListener>,
}

pub(super) struct InboundState {
    pub(super) listeners: Arc<[MessageListener]>,
    pub(super) in_tx: Option<mpsc::Sender<WsMessage>>,
    pub(super) draining: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InboundDelivery {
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

pub(super) struct WsInner {
    pub(super) id: u64,
    pub(super) protocol: Option<String>,
    pub(super) ready_state: AtomicU8,
    pub(super) pong_received: AtomicBool,
    pub(super) pong_notify: Notify,
    pub(super) closed_notify: Notify,
    pub(super) data_tx: mpsc::Sender<WsDataCommand>,
    pub(super) ctrl_tx: mpsc::UnboundedSender<WsControlCommand>,
    pub(super) inbound: Mutex<InboundState>,
    pub(super) in_rx: tokio::sync::Mutex<mpsc::Receiver<WsMessage>>,
    pub(super) close_state: Mutex<CloseState>,
    pub(super) error_listeners: Mutex<Vec<ErrorListener>>,
}

impl WsInner {
    /// Dispatches `msg` to registered `on_message` listeners if any exist and no initial queue
    /// drain is in progress.
    /// Returns `None` when consumed by listeners, or `Some(msg)` when no listeners are active.
    pub(super) fn dispatch_to_listeners(&self, msg: WsMessage) -> Option<WsMessage> {
        let listeners = {
            let state = lock(&self.inbound);
            if state.draining || state.listeners.is_empty() {
                return Some(msg);
            }
            Arc::clone(&state.listeners)
        };
        invoke_message_listeners(&listeners, msg);
        None
    }

    /// Atomically dispatches `msg` to active `on_message` listeners or enqueues it onto the
    /// bounded inbound channel without blocking.
    pub(super) fn deliver_inbound(&self, msg: WsMessage) -> InboundDelivery {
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

    pub(super) fn emit_message(&self, msg: WsMessage) {
        let _ = self.dispatch_to_listeners(msg);
    }

    pub(super) fn close_inbound(&self) {
        let _ = lock(&self.inbound).in_tx.take();
    }

    pub(super) fn emit_close(&self, code: Option<u16>, reason: String) {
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

    pub(super) fn emit_error(&self, err: String) {
        let listeners = lock(&self.error_listeners).clone();
        for cb in listeners {
            let _ = catch_unwind(AssertUnwindSafe(|| cb(err.clone())));
        }
    }

    pub(super) fn record_pong(&self) {
        self.pong_received.store(true, Ordering::SeqCst);
        self.pong_notify.notify_waiters();
    }
}

/// Runtime-neutral, `Send + Sync` server-side WebSocket connection handle.
#[derive(Clone)]
pub struct ServerWebSocket {
    pub(super) inner: Arc<WsInner>,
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

    /// Asynchronously sends a WebSocket message (text or binary), awaiting outbound queue
    /// capacity under backpressure instead of terminating the connection.
    ///
    /// Returns [`WsSendError::Closed`] if the connection is not open or closes while waiting.
    pub async fn send_async(&self, msg: WsMessage) -> Result<(), WsSendError> {
        let cmd = match msg {
            WsMessage::Text(t) => WsDataCommand::Text(t),
            WsMessage::Binary(b) => WsDataCommand::Binary(b),
        };
        self.send_data_async(cmd).await
    }

    /// Asynchronously sends a UTF-8 text frame, awaiting outbound queue capacity under
    /// backpressure instead of terminating the connection.
    ///
    /// Returns [`WsSendError::Closed`] if the connection is not open or closes while waiting.
    pub async fn send_text_async(&self, text: impl Into<String>) -> Result<(), WsSendError> {
        self.send_data_async(WsDataCommand::Text(text.into())).await
    }

    /// Asynchronously sends a binary frame, awaiting outbound queue capacity under
    /// backpressure instead of terminating the connection.
    ///
    /// Returns [`WsSendError::Closed`] if the connection is not open or closes while waiting.
    pub async fn send_binary_async(&self, data: impl Into<Vec<u8>>) -> Result<(), WsSendError> {
        self.send_data_async(WsDataCommand::Binary(data.into()))
            .await
    }

    /// Receives the next inbound WebSocket message from the bounded receive queue.
    ///
    /// Returns `None` once the connection closes and all buffered messages have been drained.
    /// When `on_message` listeners are registered, inbound frames are dispatched to those
    /// listeners instead of being enqueued for `recv()`.
    pub async fn recv(&self) -> Option<WsMessage> {
        let mut guard = self.inner.in_rx.lock().await;
        guard.recv().await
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
    ///
    /// When registering the first listener, any frames already buffered in the inbound receive
    /// queue are drained and delivered in exact FIFO order before subsequent frames bypass the
    /// queue.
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
            let _ = catch_unwind(AssertUnwindSafe(|| listener(code, reason)));
        }
    }

    /// Registers a listener invoked on WebSocket protocol errors.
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
        let (data_tx, data_rx) = mpsc::channel(capacity.max(1));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::channel(DEFAULT_WS_RECV_QUEUE_CAPACITY);
        let inner = Arc::new(WsInner {
            id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
            protocol: None,
            ready_state: AtomicU8::new(WsReadyState::Open as u8),
            pong_received: AtomicBool::new(false),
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
