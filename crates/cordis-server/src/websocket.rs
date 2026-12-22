//! Runtime-neutral [`ServerWebSocket`] handle backed by `ntex::ws`.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::lock::lock;
use ntex::http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use ntex::http::{body::BodySize, h1};
use ntex::io::{DispatchItem, Dispatcher, IoRef, Reason};
use ntex::service::{Ctx, Pipeline, Service};
use ntex::time::Seconds;
use ntex::util::Bytes as NtexBytes;
use ntex::web::{HttpRequest, ws};
use ntex::ws::{
    self as ntex_ws, CloseCode, CloseReason, Codec as WsCodec, Frame, Item, Message,
    error::ProtocolError,
};
use tokio::sync::{Notify, mpsc};

use crate::http::sanitize_header_value;
use crate::protocol::{HttpError, ServerConfig, ServerError, WsAcceptOptions};

static NEXT_WS_ID: AtomicU64 = AtomicU64::new(1);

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
}

enum OutMsg {
    Data(WsMessage),
    Ping,
    Close(Option<u16>, Option<String>),
    Terminate,
}

type CloseCb = Arc<dyn Fn(Option<u16>, String) + Send + Sync + 'static>;
type CloseState = (Option<(Option<u16>, String)>, Vec<CloseCb>);

struct WsInner {
    id: u64,
    protocol: Option<String>,
    state: AtomicU8,
    tx: mpsc::Sender<OutMsg>,
    recv_tx: Mutex<Option<mpsc::Sender<WsMessage>>>,
    recv_rx: tokio::sync::Mutex<mpsc::Receiver<WsMessage>>,
    close_state: Mutex<CloseState>,
    pong_ok: AtomicBool,
    pong_notify: Notify,
    closed_notify: Notify,
}

impl WsInner {
    fn emit_message(&self, msg: WsMessage) {
        if let Some(ref tx) = *lock(&self.recv_tx)
            && tx.try_send(msg).is_err()
        {
            let _ = self
                .tx
                .try_send(OutMsg::Close(Some(1008), Some("queue full".into())));
        }
    }

    fn emit_close(&self, code: Option<u16>, reason: String) {
        let mut st = lock(&self.close_state);
        if st.0.is_some() {
            return;
        }
        st.0 = Some((code, reason.clone()));
        let cbs = std::mem::take(&mut st.1);
        drop(st);
        self.state.store(3, Ordering::SeqCst);
        *lock(&self.recv_tx) = None;
        self.closed_notify.notify_waiters();
        cbs.into_iter().for_each(|cb| cb(code, reason.clone()));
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
        match self.inner.state.load(Ordering::SeqCst) {
            0 => WsReadyState::Connecting,
            1 => WsReadyState::Open,
            2 => WsReadyState::Closing,
            _ => WsReadyState::Closed,
        }
    }
    pub fn send(&self, msg: WsMessage) -> Result<(), WsSendError> {
        if self.ready_state() != WsReadyState::Open {
            return Err(WsSendError::Closed);
        }
        self.inner
            .tx
            .try_send(OutMsg::Data(msg))
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => WsSendError::QueueFull,
                mpsc::error::TrySendError::Closed(_) => WsSendError::Closed,
            })
    }
    pub async fn send_async(&self, msg: WsMessage) -> Result<(), WsSendError> {
        if self.ready_state() != WsReadyState::Open {
            return Err(WsSendError::Closed);
        }
        self.inner
            .tx
            .send(OutMsg::Data(msg))
            .await
            .map_err(|_| WsSendError::Closed)
    }
    pub async fn recv(&self) -> Option<WsMessage> {
        self.inner.recv_rx.lock().await.recv().await
    }
    pub fn close(&self, code: Option<u16>, reason: Option<String>) {
        if self
            .inner
            .state
            .compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let _ = self.inner.tx.try_send(OutMsg::Close(code, reason));
        }
    }
    pub fn terminate(&self) {
        self.inner.state.store(2, Ordering::SeqCst);
        let _ = self.inner.tx.try_send(OutMsg::Terminate);
    }
    pub fn on_close(&self, cb: impl Fn(Option<u16>, String) + Send + Sync + 'static) {
        let cb: CloseCb = Arc::new(cb);
        let mut st = lock(&self.inner.close_state);
        if let Some((c, r)) = st.0.clone() {
            drop(st);
            cb(c, r);
        } else {
            st.1.push(cb);
        }
    }
}

struct WsFrameService {
    inner: Arc<WsInner>,
    frag: RefCell<Option<(bool, Vec<u8>)>>,
    max_payload: usize,
}

impl WsFrameService {
    fn fail(&self, (io, c): &(IoRef, WsCodec), cc: CloseCode, n: u16, m: &str) -> Option<Message> {
        self.inner.emit_close(Some(n), m.to_owned());
        let io = io.clone();
        ntex::rt::spawn(async move { io.close() });
        (!c.is_closed()).then_some(Message::Close(Some(CloseReason {
            code: cc,
            description: Some(m.to_owned()),
        })))
    }
    fn emit(&self, conn: &(IoRef, WsCodec), text: bool, buf: Vec<u8>) -> Option<Message> {
        let msg = if !text {
            WsMessage::Binary(buf)
        } else if let Ok(s) = String::from_utf8(buf) {
            WsMessage::Text(s)
        } else {
            return self.fail(conn, CloseCode::Invalid, 1007, "Invalid UTF-8");
        };
        self.inner.emit_message(msg);
        None
    }
}

impl Service<(IoRef, WsCodec), DispatchItem<WsCodec>> for WsFrameService {
    type Res = Option<Message>;
    type Error = std::io::Error;

    async fn call(
        &self,
        item: DispatchItem<WsCodec>,
        ctx: Ctx<'_, Self, (IoRef, WsCodec)>,
    ) -> Result<Self::Res, Self::Error> {
        let conn = ctx.st();
        let frame = match item {
            DispatchItem::Item(f) => f,
            DispatchItem::Stop(Reason::Decoder(e)) => {
                let (cc, n, m) = if matches!(e, ProtocolError::Overflow) {
                    (CloseCode::Size, 1009, "Message too big")
                } else {
                    (CloseCode::Protocol, 1002, "Protocol error")
                };
                return Ok(self.fail(conn, cc, n, m));
            }
            DispatchItem::Stop(Reason::Service) => {
                return Ok(Some(Message::Close(Some(CloseReason::from(
                    CloseCode::Away,
                )))));
            }
            _ => return Ok(None),
        };
        Ok(match frame {
            Frame::Text(b) => self.emit(conn, true, b.to_vec()),
            Frame::Binary(b) => self.emit(conn, false, b.to_vec()),
            Frame::Continuation(Item::FirstText(b)) => {
                *self.frag.borrow_mut() = Some((true, b.to_vec()));
                None
            }
            Frame::Continuation(Item::FirstBinary(b)) => {
                *self.frag.borrow_mut() = Some((false, b.to_vec()));
                None
            }
            Frame::Continuation(it @ (Item::Continue(_) | Item::Last(_))) => {
                let last = matches!(it, Item::Last(_));
                let (Item::Continue(b) | Item::Last(b)) = it else {
                    unreachable!()
                };
                let mut f = self.frag.borrow_mut();
                let Some((t, mut buf)) = f.take() else {
                    return Ok(self.fail(
                        conn,
                        CloseCode::Protocol,
                        1002,
                        "Unexpected continuation",
                    ));
                };
                if self.max_payload > 0 && buf.len() + b.len() > self.max_payload {
                    return Ok(self.fail(conn, CloseCode::Size, 1009, "Message too big"));
                }
                buf.extend_from_slice(&b);
                if last {
                    self.emit(conn, t, buf)
                } else {
                    *f = Some((t, buf));
                    None
                }
            }
            Frame::Ping(p) => Some(Message::Pong(p)),
            Frame::Pong(_) => {
                self.inner.pong_ok.store(true, Ordering::SeqCst);
                self.inner.pong_notify.notify_waiters();
                None
            }
            Frame::Close(r) => {
                let (c, d) = r.as_ref().map_or((None, String::new()), |x| {
                    (
                        Some(x.code.into()),
                        x.description.clone().unwrap_or_default(),
                    )
                });
                self.inner.emit_close(c, d);
                let io = conn.0.clone();
                ntex::rt::spawn(async move { io.close() });
                (!conn.1.is_closed()).then_some(Message::Close(r))
            }
        })
    }
}

pub(crate) async fn accept_ntex_upgrade(
    req: HttpRequest,
    opts: WsAcceptOptions,
    cfg: &ServerConfig,
) -> Result<ServerWebSocket, ServerError> {
    let mut rb =
        ntex_ws::handshake(req.head()).map_err(|e| HttpError::new(400, Some(e.to_string())))?;
    let proto = if let Some(ref p) = opts.protocol {
        let valid = !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if !valid || !ws::subprotocols(&req).any(|o| o == p) {
            return Err(HttpError::new(400, Some("Invalid WebSocket subprotocol")).into());
        }
        rb.set_header(SEC_WEBSOCKET_PROTOCOL, p.as_str());
        Some(p.clone())
    } else {
        None
    };
    const SKIP: &[&str] = &[
        "connection",
        "upgrade",
        "sec-websocket-accept",
        "sec-websocket-key",
        "sec-websocket-version",
    ];
    for (k, v) in &opts.headers {
        if !SKIP.iter().any(|s| s.eq_ignore_ascii_case(k))
            && let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&sanitize_header_value(v)),
            )
        {
            rb.header(hn, hv);
        }
    }
    let (io, h1_codec) = req
        .head()
        .take_io()
        .ok_or_else(|| ServerError::internal("websocket upgrade io unavailable"))?;
    io.encode(
        h1::Message::Item((rb.build().into_parts().0, BodySize::Empty)),
        &h1_codec,
    )
    .map_err(|_| ServerError::internal("handshake encode failed"))?;
    let max_sz = if cfg.max_payload == 0 {
        usize::MAX
    } else {
        cfg.max_payload
    };
    let codec = WsCodec::new().max_size(max_sz).max_message_size(max_sz);
    let io_ref = io.get_ref();
    let ((tx, mut rx), (recv_tx, recv_rx)) = (mpsc::channel(256), mpsc::channel(256));
    let inner = Arc::new(WsInner {
        id: NEXT_WS_ID.fetch_add(1, Ordering::Relaxed),
        protocol: proto,
        state: AtomicU8::new(1),
        tx,
        recv_tx: Mutex::new(Some(recv_tx)),
        recv_rx: tokio::sync::Mutex::new(recv_rx),
        close_state: Mutex::new((None, Vec::new())),
        pong_ok: AtomicBool::new(false),
        pong_notify: Notify::new(),
        closed_notify: Notify::new(),
    });
    let (w_io, w_codec, w_in) = (io_ref.clone(), codec.clone(), Arc::clone(&inner));
    ntex::rt::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            let msg = match cmd {
                OutMsg::Data(WsMessage::Text(t)) => Message::Text(t.into()),
                OutMsg::Data(WsMessage::Binary(b)) => Message::Binary(NtexBytes::from(b)),
                OutMsg::Ping if !w_codec.is_closed() => Message::Ping(NtexBytes::new()),
                OutMsg::Ping => continue,
                OutMsg::Close(code, reason) => {
                    if !w_codec.is_closed() {
                        let r = code.map(|c| CloseReason {
                            code: CloseCode::from(c),
                            description: reason.clone(),
                        });
                        let _ = w_io.encode(Message::Close(r), &w_codec);
                    }
                    w_io.close();
                    w_in.emit_close(code, reason.unwrap_or_default());
                    break;
                }
                OutMsg::Terminate => {
                    w_io.terminate();
                    w_in.emit_close(None, String::new());
                    break;
                }
            };
            let _ = w_io.encode(msg, &w_codec);
        }
    });
    let ws = ServerWebSocket {
        inner: Arc::clone(&inner),
    };
    if let Some(iv) = cfg.heartbeat_interval_ms.filter(|&ms| ms > 0) {
        let (to, h_ws, h_in) = (
            cfg.heartbeat_timeout_ms.unwrap_or(iv).max(1),
            ws.clone(),
            Arc::clone(&inner),
        );
        ntex::rt::spawn(async move {
            while h_ws.ready_state() == WsReadyState::Open {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(iv)) => {}
                    _ = h_in.closed_notify.notified() => break,
                }
                h_in.pong_ok.store(false, Ordering::SeqCst);
                if h_in.tx.try_send(OutMsg::Ping).is_err() {
                    break;
                }
                let got = tokio::select! {
                    _ = h_in.pong_notify.notified() => h_in.pong_ok.load(Ordering::SeqCst),
                    _ = h_in.closed_notify.notified() => return,
                    _ = tokio::time::sleep(Duration::from_millis(to)) => false,
                };
                if !got {
                    h_ws.terminate();
                    break;
                }
            }
        });
    }
    let svc = WsFrameService {
        inner: Arc::clone(&inner),
        frag: RefCell::new(None),
        max_payload: cfg.max_payload,
    };
    let disp = Dispatcher::new(io, codec.clone(), Pipeline::new((io_ref, codec), svc))
        .max_inflight(1)
        .keepalive_timeout(Seconds::ZERO)
        .skip_first_frame_timeout();
    ntex::rt::spawn(async move {
        let _ = disp.await;
        inner.emit_close(None, String::new());
    });
    Ok(ws)
}
