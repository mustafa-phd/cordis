use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use ntex::util::Bytes as NtexBytes;
use ntex::ws::Item;

use super::types::WsControlCommand;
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
