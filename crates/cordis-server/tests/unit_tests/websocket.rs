use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use ntex::util::Bytes as NtexBytes;
use ntex::ws::Item;

use cordis_server::websocket::*;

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
    assert!(ws.send_control(WsControlCommand::Ping));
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
    ws.emit_message(WsMessage::Text("dropped".to_owned()));

    // Single listener: receives moved payload.
    let received_a = Arc::new(Mutex::new(Vec::<WsMessage>::new()));
    let a_cb = Arc::clone(&received_a);
    ws.on_message(move |msg| {
        lock(&a_cb).push(msg);
    });
    ws.emit_message(WsMessage::Text("hello".to_owned()));
    ws.emit_message(WsMessage::Binary(vec![1, 2, 3]));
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
    ws_multi.emit_message(WsMessage::Text("broadcast".to_owned()));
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
    ws.emit_message(WsMessage::Text("frame-1".to_owned()));
    assert!(registered.load(Ordering::SeqCst));
    assert!(lock(&late_hits).is_empty());

    // Second frame invokes the newly registered listener.
    ws.emit_message(WsMessage::Text("frame-2".to_owned()));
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

#[test]
fn ws_emit_message_catches_listener_panic_and_runs_siblings() {
    // Single panicking listener (exercises the moved `last(msg)` fast path).
    let ws_single = ServerWebSocket::new_for_test();
    ws_single.on_message(|_| panic!("single-listener-boom"));
    ws_single.emit_message(WsMessage::Text("single".to_owned()));

    // Multi-listener fan-out where first and last listeners panic: middle sibling still runs.
    let ws = ServerWebSocket::new_for_test();
    let seen = Arc::new(Mutex::new(Vec::<WsMessage>::new()));
    let seen_cb = Arc::clone(&seen);

    ws.on_message(|_| panic!("first-listener-boom"));
    ws.on_message(move |msg| {
        lock(&seen_cb).push(msg);
    });
    ws.on_message(|_| panic!("last-listener-boom"));

    ws.emit_message(WsMessage::Text("survives".to_owned()));
    assert_eq!(*lock(&seen), vec![WsMessage::Text("survives".to_owned())]);
}

#[test]
fn ws_emit_close_and_late_on_close_catch_panics_and_remain_idempotent() {
    let ws = ServerWebSocket::new_for_test();
    let close_events = Arc::new(Mutex::new(Vec::<(Option<u16>, String)>::new()));
    let close_cb = Arc::clone(&close_events);

    ws.on_close(|_, _| panic!("first-close-listener-boom"));
    ws.on_close(move |code, reason| {
        lock(&close_cb).push((code, reason));
    });

    ws.emit_close(Some(1000), "bye".to_owned());
    assert_eq!(ws.ready_state(), WsReadyState::Closed);
    assert_eq!(*lock(&close_events), vec![(Some(1000), "bye".to_owned())]);

    // Subsequent emit_close is idempotent and does not re-fire listeners.
    ws.emit_close(Some(1011), "duplicate".to_owned());
    assert_eq!(*lock(&close_events), vec![(Some(1000), "bye".to_owned())]);

    // Late on_close listener on an already-closed socket catches panics without unwinding caller.
    ws.on_close(|_, _| panic!("late-close-listener-boom"));

    // A non-panicking late on_close listener still receives the preserved original close info.
    let late_seen = Arc::new(Mutex::new(None));
    let late_cb = Arc::clone(&late_seen);
    ws.on_close(move |code, reason| {
        *lock(&late_cb) = Some((code, reason));
    });
    assert_eq!(*lock(&late_seen), Some((Some(1000), "bye".to_owned())));
}

#[test]
fn ws_emit_error_catches_listener_panic_and_runs_siblings() {
    let ws = ServerWebSocket::new_for_test();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_cb = Arc::clone(&seen);

    ws.on_error(|_| panic!("first-error-listener-boom"));
    ws.on_error(move |err| {
        lock(&seen_cb).push(err);
    });

    ws.emit_error("protocol fault".to_owned());
    assert_eq!(*lock(&seen), vec!["protocol fault".to_owned()]);
}

#[test]
fn close_on_drop_handles_panic_cancellation_disarm_and_idempotency() {
    use std::future::Future;
    use std::task::Poll;

    use futures_util::FutureExt;
    use ntex::SharedCfg;
    use ntex::io::testing::IoTest;
    use ntex::io::{DispatchItem, Dispatcher, Io};
    use ntex::service::{Ctx, Pipeline, Service};
    use ntex::time::Seconds;
    use ntex::ws::{Codec as WsCodec, Message};

    struct TestWsService {
        panic_on_item: bool,
    }

    impl Service<(), DispatchItem<WsCodec>> for TestWsService {
        type Res = Option<Message>;
        type Error = std::io::Error;

        async fn call(
            &self,
            item: DispatchItem<WsCodec>,
            _ctx: Ctx<'_, Self, ()>,
        ) -> Result<Self::Res, Self::Error> {
            if self.panic_on_item && matches!(item, DispatchItem::Item(_)) {
                panic!("simulated dispatcher panic");
            }
            Ok(None)
        }
    }

    fn assert_close_1011_frame(bytes: &[u8]) {
        assert!(
            bytes.len() >= 4,
            "expected RFC 6455 close frame bytes, got: {bytes:?}"
        );
        assert_eq!(bytes[0], 0x88, "expected FIN + Close opcode (0x88)");
        let payload_len = (bytes[1] & 0x7f) as usize;
        let payload = &bytes[2..2 + payload_len];
        let wire_code = u16::from_be_bytes([payload[0], payload[1]]);
        assert_eq!(wire_code, 1011);
        assert_eq!(&payload[2..], b"Internal server error");
    }

    let sys = ntex::rt::System::new("ws-close-on-drop-test", ntex::rt::DefaultRuntime);
    sys.block_on(async {
        // 1. Service panic while armed: CloseOnDrop owns Dispatcher (no outer Io), encodes
        // RFC 6455 1011 close frame, drains it to client_io, sets Closed, wakes closed_notify,
        // and fires on_close with (Some(1011), "Internal server error").
        {
            let (client_io, server_io) = IoTest::create();
            client_io.remote_buffer_cap(1024);
            let io = Io::new(server_io, SharedCfg::default());
            let io_ref = io.get_ref();
            let codec = WsCodec::new();
            let dispatcher = Dispatcher::new(
                io,
                codec.clone(),
                Pipeline::new(
                    (),
                    TestWsService {
                        panic_on_item: true,
                    },
                ),
            )
            .keepalive_timeout(Seconds::ZERO)
            .skip_first_frame_timeout();
            let ws = ServerWebSocket::new_for_test();
            let closed = Arc::new(Mutex::new(Vec::<(Option<u16>, String)>::new()));
            let closed_cb = Arc::clone(&closed);
            ws.on_close(move |code, reason| {
                lock(&closed_cb).push((code, reason));
            });

            let notified = ws.closed_notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            // Send a masked empty client Text frame (RFC 6455: FIN|Text, MASK|0, 4-byte mask)
            // to trigger TestWsService::call and unwind out of Dispatcher::poll.
            client_io.write([0x81, 0x80, 0x00, 0x00, 0x00, 0x00]);

            let guard = CloseOnDrop::for_socket(io_ref, codec, &ws, dispatcher);
            let res = std::panic::AssertUnwindSafe(async move {
                let mut guard = guard;
                if let Some(dispatcher) = guard.owner_mut() {
                    let _ = dispatcher.await;
                }
            })
            .catch_unwind()
            .await;
            assert!(res.is_err());

            assert_eq!(ws.ready_state(), WsReadyState::Closed);
            notified.await;
            assert_eq!(
                *lock(&closed),
                vec![(Some(1011), "Internal server error".to_owned())]
            );

            // Allow the spawned CloseOnDrop drain task to flush the close frame to client_io.
            ntex::time::sleep(std::time::Duration::from_millis(20)).await;
            let bytes = client_io.read_any();
            assert_close_1011_frame(&bytes);
        }

        // 2. Future cancellation while armed: dropping a pending future holding CloseOnDrop
        // (with no outer Io) drains the RFC 6455 1011 close frame to client_io and sets Closed.
        {
            let (client_io, server_io) = IoTest::create();
            client_io.remote_buffer_cap(1024);
            let io = Io::new(server_io, SharedCfg::default());
            let io_ref = io.get_ref();
            let codec = WsCodec::new();
            let dispatcher = Dispatcher::new(
                io,
                codec.clone(),
                Pipeline::new(
                    (),
                    TestWsService {
                        panic_on_item: false,
                    },
                ),
            )
            .keepalive_timeout(Seconds::ZERO)
            .skip_first_frame_timeout();
            let ws = ServerWebSocket::new_for_test();
            let closed = Arc::new(Mutex::new(Vec::<(Option<u16>, String)>::new()));
            let closed_cb = Arc::clone(&closed);
            ws.on_close(move |code, reason| {
                lock(&closed_cb).push((code, reason));
            });

            let guard = CloseOnDrop::for_socket(io_ref, codec, &ws, dispatcher);
            let mut cancelled_fut = Box::pin(async move {
                let mut guard = guard;
                if let Some(dispatcher) = guard.owner_mut() {
                    let _ = dispatcher.await;
                }
            });
            std::future::poll_fn(|cx| {
                let poll = cancelled_fut.as_mut().poll(cx);
                assert!(poll.is_pending());
                Poll::Ready(())
            })
            .await;
            drop(cancelled_fut);

            assert_eq!(ws.ready_state(), WsReadyState::Closed);
            assert_eq!(
                *lock(&closed),
                vec![(Some(1011), "Internal server error".to_owned())]
            );

            ntex::time::sleep(std::time::Duration::from_millis(20)).await;
            let bytes = client_io.read_any();
            assert_close_1011_frame(&bytes);
        }

        // 3. Disarmed guard does not emit close or alter state on normal completion.
        {
            let (_client_io, server_io) = IoTest::create();
            let io = Io::new(server_io, SharedCfg::default());
            let io_ref = io.get_ref();
            let codec = WsCodec::new();
            let dispatcher = Dispatcher::new(
                io,
                codec.clone(),
                Pipeline::new(
                    (),
                    TestWsService {
                        panic_on_item: false,
                    },
                ),
            )
            .keepalive_timeout(Seconds::ZERO)
            .skip_first_frame_timeout();
            let ws = ServerWebSocket::new_for_test();
            let closed = Arc::new(Mutex::new(Vec::<(Option<u16>, String)>::new()));
            let closed_cb = Arc::clone(&closed);
            ws.on_close(move |code, reason| {
                lock(&closed_cb).push((code, reason));
            });

            let mut guard = CloseOnDrop::for_socket(io_ref, codec, &ws, dispatcher);
            guard.disarm();
            drop(guard);

            assert_eq!(ws.ready_state(), WsReadyState::Open);
            assert!(lock(&closed).is_empty());
        }

        // 4. Idempotency: if emit_close already ran, CloseOnDrop does not fire listeners twice.
        {
            let (_client_io, server_io) = IoTest::create();
            let io = Io::new(server_io, SharedCfg::default());
            let io_ref = io.get_ref();
            let codec = WsCodec::new();
            let dispatcher = Dispatcher::new(
                io,
                codec.clone(),
                Pipeline::new(
                    (),
                    TestWsService {
                        panic_on_item: false,
                    },
                ),
            )
            .keepalive_timeout(Seconds::ZERO)
            .skip_first_frame_timeout();
            let ws = ServerWebSocket::new_for_test();
            let closed = Arc::new(Mutex::new(Vec::<(Option<u16>, String)>::new()));
            let closed_cb = Arc::clone(&closed);
            ws.on_close(move |code, reason| {
                lock(&closed_cb).push((code, reason));
            });

            let guard = CloseOnDrop::for_socket(io_ref, codec, &ws, dispatcher);
            ws.emit_close(Some(1000), "normal".to_owned());
            drop(guard);

            assert_eq!(*lock(&closed), vec![(Some(1000), "normal".to_owned())]);
        }
    });
}

#[test]
fn format_upgrade_rejection_enforces_rfc9110_header_names_and_strips_control_bytes() {
    use cordis_server::HttpResponseData;

    let mut resp = HttpResponseData::new(403, b"denied".to_vec())
        .with_status_text("For\x00bid\x07den\tRea\x1fson\r\n\x7f");
    // Valid token headers with dirty values (including tab which must be kept)
    resp.headers
        .append("x-valid", "ok\x00\x07\tkeep\x1f\r\n\x7f");
    // Invalid header names that must be dropped
    resp.headers.append("", "empty-name");
    resp.headers.append("   ", "whitespace-name");
    resp.headers.append("bad name", "has-space");
    resp.headers.append("bad:name", "has-colon");
    resp.headers.append("bad\x00name", "has-nul");
    resp.headers.append("bad\x07name", "has-bel");
    resp.headers.append("bad\x7fname", "has-del");
    // Hop-by-hop & Connection-referenced headers remain blocked
    resp.headers.append("connection", "keep-alive, x-drop-hop");
    resp.headers.append("x-drop-hop", "secret");
    resp.headers.append("transfer-encoding", "chunked");
    resp.headers.append("content-length", "999");

    let raw = format_upgrade_rejection(&resp);
    let text = std::str::from_utf8(&raw).expect("valid UTF-8 rejection response");
    assert_eq!(
        text,
        concat!(
            "HTTP/1.1 403 Forbidden\tReason\r\n",
            "x-valid: ok\tkeep\r\n",
            "content-length: 6\r\n",
            "connection: close\r\n",
            "\r\n",
            "denied",
        )
    );
}

#[test]
fn format_upgrade_rejection_omits_trailing_space_when_custom_status_text_strips_empty() {
    use cordis_server::HttpResponseData;

    let resp = HttpResponseData::empty(403).with_status_text("\x00\x07\x1f\r\n\x7f");
    let raw = format_upgrade_rejection(&resp);
    let text = std::str::from_utf8(&raw).expect("valid UTF-8 rejection response");
    assert_eq!(
        text,
        "HTTP/1.1 403\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
}

#[test]
fn sanitize_ws_accept_headers_strips_control_bytes_preserves_tabs_and_drops_invalid_names() {
    let sanitized = sanitize_ws_accept_headers(&[
        (
            "X-Control".to_owned(),
            "a\x00b\x07c\td\x1fe\r\nf\x7fg".to_owned(),
        ),
        ("X-Tab-Only".to_owned(), "left\tright".to_owned()),
        ("Bad Name".to_owned(), "drop".to_owned()),
        ("Bad:Name".to_owned(), "drop".to_owned()),
        ("Bad\x00Name".to_owned(), "drop".to_owned()),
        ("Bad\x7fName".to_owned(), "drop".to_owned()),
        ("".to_owned(), "drop".to_owned()),
    ]);
    assert_eq!(
        sanitized,
        vec![
            ("X-Control".to_owned(), "abc\tdefg".to_owned()),
            ("X-Tab-Only".to_owned(), "left\tright".to_owned()),
        ]
    );
}
