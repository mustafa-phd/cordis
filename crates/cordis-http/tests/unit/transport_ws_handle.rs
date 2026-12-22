use cordis_http::events::WsMessage;
use cordis_http::transport::{WsContinuationItem, WsContinuationReassembler};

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
