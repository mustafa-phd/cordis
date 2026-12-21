use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use ntex::ws::Item as WsContinuationItem;
use tokio::sync::{Notify, mpsc};

use crate::error::{HttpError, HttpErrorCode};
use crate::events::{WsHandleBackend, WsMessage, WsOpenInfo, WsReadyFuture};

const WS_INCOMING_CHANNEL_CAPACITY: usize = 64;
const WS_OUTGOING_CHANNEL_CAPACITY: usize = 64;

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

/// Client-owned WebSocket handle; dropping the last clone drops both `cmd_tx` and `in_rx`
/// so `execute_websocket` promptly terminates its writer/reader loops and closes the socket.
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
                // Queue is full under backpressure: wake writer out-of-band so close is never dropped.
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
        Box::pin(async move {
            let mut guard = rx.lock().await;
            guard.recv().await
        })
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
pub(super) struct WsContinuationReassembler {
    max_bytes: usize,
    active: Option<(ContinuationKind, Vec<u8>)>,
}

impl WsContinuationReassembler {
    pub(super) fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            active: None,
        }
    }

    pub(super) fn push(&mut self, item: WsContinuationItem) -> Result<Option<WsMessage>, String> {
        match item {
            WsContinuationItem::FirstText(b) => {
                if self.active.is_some() {
                    self.active = None;
                    return Err(
                        "unexpected WebSocket FirstText while continuation is in progress"
                            .to_owned(),
                    );
                }
                if b.len() > self.max_bytes {
                    return Err(format!(
                        "WebSocket fragmented message exceeds maximum size of {} bytes",
                        self.max_bytes
                    ));
                }
                self.active = Some((ContinuationKind::Text, b.to_vec()));
                Ok(None)
            }
            WsContinuationItem::FirstBinary(b) => {
                if self.active.is_some() {
                    self.active = None;
                    return Err(
                        "unexpected WebSocket FirstBinary while continuation is in progress"
                            .to_owned(),
                    );
                }
                if b.len() > self.max_bytes {
                    return Err(format!(
                        "WebSocket fragmented message exceeds maximum size of {} bytes",
                        self.max_bytes
                    ));
                }
                self.active = Some((ContinuationKind::Binary, b.to_vec()));
                Ok(None)
            }
            WsContinuationItem::Continue(b) => {
                let Some((_, ref mut buf)) = self.active else {
                    return Err("unexpected WebSocket continuation frame".to_owned());
                };
                if buf
                    .len()
                    .checked_add(b.len())
                    .is_none_or(|n| n > self.max_bytes)
                {
                    self.active = None;
                    return Err(format!(
                        "WebSocket fragmented message exceeds maximum size of {} bytes",
                        self.max_bytes
                    ));
                }
                buf.extend_from_slice(&b);
                Ok(None)
            }
            WsContinuationItem::Last(b) => {
                let Some((kind, mut buf)) = self.active.take() else {
                    return Err("unexpected WebSocket final continuation frame".to_owned());
                };
                if buf
                    .len()
                    .checked_add(b.len())
                    .is_none_or(|n| n > self.max_bytes)
                {
                    return Err(format!(
                        "WebSocket fragmented message exceeds maximum size of {} bytes",
                        self.max_bytes
                    ));
                }
                buf.extend_from_slice(&b);
                match kind {
                    ContinuationKind::Text => String::from_utf8(buf)
                        .map(|text| Some(WsMessage::Text(text)))
                        .map_err(|_| {
                            "invalid UTF-8 in fragmented WebSocket text message".to_owned()
                        }),
                    ContinuationKind::Binary => Ok(Some(WsMessage::Binary(buf))),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_continuation_reassembler_handles_text_binary_utf8_and_caps() {
        // Valid text split across multi-byte UTF-8 boundary ("héllo 🚀").
        let text = "héllo 🚀";
        let bytes = text.as_bytes();
        let mut r = WsContinuationReassembler::new(64);
        assert_eq!(
            r.push(WsContinuationItem::FirstText(
                ntex::util::Bytes::copy_from_slice(&bytes[..2])
            ))
            .unwrap(),
            None
        );
        assert_eq!(
            r.push(WsContinuationItem::Continue(
                ntex::util::Bytes::copy_from_slice(&bytes[2..7])
            ))
            .unwrap(),
            None
        );
        assert_eq!(
            r.push(WsContinuationItem::Last(
                ntex::util::Bytes::copy_from_slice(&bytes[7..])
            ))
            .unwrap(),
            Some(WsMessage::Text(text.to_owned()))
        );

        // Valid binary across 3 fragments.
        assert_eq!(
            r.push(WsContinuationItem::FirstBinary(
                ntex::util::Bytes::from_static(&[1, 2])
            ))
            .unwrap(),
            None
        );
        assert_eq!(
            r.push(WsContinuationItem::Continue(
                ntex::util::Bytes::from_static(&[3, 4])
            ))
            .unwrap(),
            None
        );
        assert_eq!(
            r.push(WsContinuationItem::Last(ntex::util::Bytes::from_static(&[
                5, 6
            ])))
            .unwrap(),
            Some(WsMessage::Binary(vec![1, 2, 3, 4, 5, 6]))
        );

        // Unexpected Continue / Last without First fails cleanly.
        assert!(
            r.push(WsContinuationItem::Continue(
                ntex::util::Bytes::from_static(b"x")
            ))
            .is_err()
        );
        assert!(
            r.push(WsContinuationItem::Last(ntex::util::Bytes::from_static(
                b"x"
            )))
            .is_err()
        );

        // Nested First while active fails cleanly and resets state.
        assert_eq!(
            r.push(WsContinuationItem::FirstText(
                ntex::util::Bytes::from_static(b"a")
            ))
            .unwrap(),
            None
        );
        assert!(
            r.push(WsContinuationItem::FirstBinary(
                ntex::util::Bytes::from_static(b"b")
            ))
            .is_err()
        );

        // Invalid UTF-8 in fragmented text fails cleanly.
        assert_eq!(
            r.push(WsContinuationItem::FirstText(
                ntex::util::Bytes::from_static(&[0xff])
            ))
            .unwrap(),
            None
        );
        assert!(
            r.push(WsContinuationItem::Last(ntex::util::Bytes::from_static(&[
                0xfe
            ])))
            .is_err()
        );

        // Strict size cap enforced across fragments.
        let mut capped = WsContinuationReassembler::new(8);
        assert_eq!(
            capped
                .push(WsContinuationItem::FirstBinary(
                    ntex::util::Bytes::from_static(b"1234")
                ))
                .unwrap(),
            None
        );
        assert_eq!(
            capped
                .push(WsContinuationItem::Continue(
                    ntex::util::Bytes::from_static(b"5678")
                ))
                .unwrap(),
            None
        );
        let err = capped
            .push(WsContinuationItem::Last(ntex::util::Bytes::from_static(
                b"9",
            )))
            .unwrap_err();
        assert!(
            err.contains("exceeds maximum size"),
            "unexpected err: {err}"
        );
    }
}
