use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ntex::http::body::BodySize;
use ntex::http::h1;
use ntex::http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use ntex::io::{DispatchItem, Dispatcher, IoRef, Reason};
use ntex::service::{Ctx, Pipeline, Service};
use ntex::time::Seconds;
use ntex::util::Bytes as NtexBytes;
use ntex::web::{HttpRequest, ws};
use ntex::ws::{
    self as ntex_ws, CloseCode, CloseReason, Codec as WsCodec, Frame, Message, error::ProtocolError,
};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::body::HttpResponseData;
use crate::error::{HttpError, ServerError};
use crate::http_util::is_valid_http_token;
use crate::protocol::WsAcceptOptions;

use super::assembler::{WsAssembleError, WsMessageAssembler};
use super::types::{
    CloseState, InboundDelivery, InboundState, NEXT_WS_ID, ServerWebSocket, WsConfig,
    WsControlCommand, WsDataCommand, WsInner, WsMessage, WsReadyState, WsRecvOverflowPolicy,
};
use super::upgrade::{sanitize_ws_accept_headers, write_upgrade_rejection};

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

    fn deliver_message(&self, msg: WsMessage, conn: &WsConnState) -> Option<Message> {
        if self.inner.ready_state.load(Ordering::SeqCst) != WsReadyState::Open as u8 {
            return None;
        }
        match self.inner.deliver_inbound(msg) {
            InboundDelivery::Delivered | InboundDelivery::Closed => None,
            InboundDelivery::QueueFull => match self.recv_overflow_policy {
                WsRecvOverflowPolicy::CloseConnection => {
                    self.assembler.borrow_mut().reset();
                    let reason = CloseReason {
                        code: CloseCode::Policy,
                        description: Some("WebSocket receive queue overflow".to_owned()),
                    };
                    self.inner
                        .emit_error("WebSocket receive queue overflow".to_owned());
                    if !conn.codec.is_closed() {
                        let _ = conn.io.encode(Message::Close(Some(reason)), &conn.codec);
                    }
                    conn.io.close();
                    self.inner
                        .emit_close(Some(1008), "WebSocket receive queue overflow".to_owned());
                    None
                }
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
            Frame::Text(bytes) => {
                let res = self.assembler.borrow_mut().push_text_bytes(bytes);
                match res {
                    Ok(msg) => Ok(self.deliver_message(msg, conn)),
                    Err(WsAssembleError::PayloadTooLarge) => Ok(self.reject_oversized(conn)),
                }
            }
            Frame::Binary(bytes) => {
                let res = self.assembler.borrow_mut().push_binary_bytes(bytes);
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
                            while let Ok(data) = data_rx.try_recv() {
                                if codec.is_closed() {
                                    break;
                                }
                                match data {
                                    WsDataCommand::Text(text) => {
                                        let _ = io.encode(Message::Text(text.into()), &codec);
                                    }
                                    WsDataCommand::Binary(data) => {
                                        let _ = io.encode(
                                            Message::Binary(NtexBytes::from(data)),
                                            &codec,
                                        );
                                    }
                                }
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

pub(super) struct HeartbeatTaskGuard {
    counter: Option<Arc<AtomicUsize>>,
}

impl HeartbeatTaskGuard {
    pub(super) fn new(counter: Option<Arc<AtomicUsize>>) -> Self {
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

#[doc(hidden)]
pub struct CloseOnDrop<D: 'static> {
    io: IoRef,
    codec: WsCodec,
    inner: Arc<WsInner>,
    io_owner: Option<D>,
    armed: bool,
}

impl<D: 'static> CloseOnDrop<D> {
    pub(super) fn new(io: IoRef, codec: WsCodec, inner: Arc<WsInner>, io_owner: D) -> Self {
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
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                ntex::rt::spawn(async move {
                    let _io_owner = io_owner;
                    let _ = ntex::time::timeout(drain_timeout, io.on_disconnect()).await;
                });
            }));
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
    let recv_capacity = config.recv_queue_capacity.max(1);
    let (data_tx, data_rx) = mpsc::channel::<WsDataCommand>(queue_capacity);
    let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<WsControlCommand>();
    let (in_tx, in_rx) = mpsc::channel::<WsMessage>(recv_capacity);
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

    let _ = ready_tx.send(Ok(ws_handle));
    ready_rx
        .await
        .map_err(|_| ServerError::internal("websocket handshake failed"))?
}
