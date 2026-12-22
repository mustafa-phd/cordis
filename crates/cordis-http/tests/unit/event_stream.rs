#[cfg(not(target_arch = "wasm32"))]
use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use cordis_http::body::BoxByteStream;
use cordis_http::config::DEFAULT_MAX_SSE_EVENT_BYTES;
use cordis_http::error::{HttpError, HttpErrorCode};
#[cfg(not(target_arch = "wasm32"))]
use cordis_http::event_stream::parse_event_stream_with_limit;
use cordis_http::event_stream::{ServerSentEvent, SseParser};

fn feed_chunks(chunks: &[&[u8]], limit: Option<usize>) -> Result<Vec<ServerSentEvent>, HttpError> {
    let mut parser = SseParser::with_limit(limit);
    for chunk in chunks {
        parser.feed(chunk)?;
    }
    Ok(parser.into_ready_events())
}

#[test]
fn split_utf8_bom_variants() {
    // 1 + 1 + 1 split BOM
    let events = feed_chunks(
        &[b"\xEF", b"\xBB", b"\xBF", b"data: one\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "one");

    // 2 + 1 split BOM with payload in same chunk
    let events = feed_chunks(
        &[b"\xEF\xBB", b"\xBFdata: two\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "two");

    // 1 + 2 split BOM
    let events = feed_chunks(
        &[b"\xEF", b"\xBB\xBF", b"data: three\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "three");

    // Only the very first BOM is stripped; a second BOM stays in the first field name
    let events = feed_chunks(
        &[b"\xEF\xBB\xBF\xEF\xBB\xBFdata: ignored\ndata: kept\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "kept");
}

#[test]
fn non_bom_0xef_prefixes() {
    // Valid 3-byte UTF-8 starting with 0xEF: U+FF01 (EF BC 81) split 1 + 2
    let events = feed_chunks(
        &[b"\xEF", b"\xBC\x81: comment\ndata: ok\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "ok");

    // Valid 3-byte UTF-8 starting with 0xEF 0xBB: U+FEFE (EF BB BE) split 2 + 1
    let events = feed_chunks(
        &[b"\xEF\xBB", b"\xBE\ndata: after-fefe\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "after-fefe");

    // Invalid 0xEF followed by ASCII in 1-byte chunks
    let events = feed_chunks(
        &[b"\xEF", b"x", b"\ndata: after-bad-ef\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "after-bad-ef");

    // Invalid 0xEF 0xBB followed by newline then valid data
    let events = feed_chunks(
        &[b"\xEF\xBB", b"\ndata: after-bad-efbb\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "after-bad-efbb");

    // Invalid 0xEF followed by a 4-byte emoji split across chunks in pending recovery
    let events = feed_chunks(
        &[b"\xEF", b"\n\xF0", b"\x9F\x98\x80\ndata: emoji\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "emoji");
}

#[test]
fn split_multibyte_utf8_characters() {
    // 2-byte (é = C3 A9), 3-byte (中 = E4 B8 AD), 4-byte (😀 = F0 9F 98 80)
    // split at every possible byte boundary
    let payload = "data: é中😀\n\n".as_bytes();
    for chunk_size in 1..=5 {
        let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
        let events = feed_chunks(&chunks, Some(DEFAULT_MAX_SSE_EVENT_BYTES)).unwrap();
        assert_eq!(events.len(), 1, "chunk_size={chunk_size}");
        assert_eq!(events[0].data, "é中😀", "chunk_size={chunk_size}");
    }
}

#[test]
fn invalid_utf8_replacement() {
    // Single invalid byte mid-chunk and at end-of-chunk (must emit U+FFFD immediately)
    let events = feed_chunks(
        &[b"data: a\xFF", b"b\xFE\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "a\u{FFFD}b\u{FFFD}");

    // Truncated 4-byte sequence followed by ASCII mid-chunk (not at end of slice)
    let events = feed_chunks(
        &[b"data: \xF0\x9F\x98ok\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "\u{FFFD}ok");

    // Truncated 3-byte sequence at end of chunk 1 followed by ASCII in chunk 2
    let events = feed_chunks(
        &[b"data: \xE4\xB8", b"ok\n\n"],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "\u{FFFD}ok");

    // Overlong sequence (C0 AF) emits two replacement characters
    let events = feed_chunks(&[b"data: \xC0\xAF\n\n"], Some(DEFAULT_MAX_SSE_EVENT_BYTES)).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "\u{FFFD}\u{FFFD}");
}

#[test]
fn split_crlf_endings() {
    // \r at end of chunk followed by \n at start of next chunk must be a single line break
    let events = feed_chunks(
        &[
            b"data: line1\r",
            b"\ndata: line2\r",
            b"\n\r",
            b"\ndata: next\r",
            b"\r",
        ],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].data, "line1\nline2");
    assert_eq!(events[1].data, "next");
}

#[test]
fn max_event_bytes_zero_copy_and_split_lines_and_capacity_reuse() {
    // Zero-copy complete line exceeding limit
    let err = feed_chunks(&[b"data: 1234567890\n"], Some(10)).unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    // Split line exceeding limit when combined
    let err = feed_chunks(&[b"data: 1234", b"567890\n"], Some(10)).unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    // Split line within limit reuses pending_line capacity across subsequent split lines
    let mut parser = SseParser::with_limit(Some(64));
    parser.feed(b"data: first-part-").unwrap();
    parser.feed(b"second-part\n\n").unwrap();
    let cap_after_first = parser.pending_line_capacity();
    assert!(cap_after_first >= "data: first-part-second-part".len());
    assert!(parser.pending_line_is_empty());

    parser.feed(b"data: short").unwrap();
    parser.feed(b"\n\n").unwrap();
    assert_eq!(parser.pending_line_capacity(), cap_after_first);
    assert_eq!(parser.ready_events().len(), 2);
    assert_eq!(parser.ready_events()[0].data, "first-part-second-part");
    assert_eq!(parser.ready_events()[1].data, "short");
}

#[test]
fn repeated_event_and_id_updates_reuse_buffers() {
    let mut parser = SseParser::with_limit(Some(DEFAULT_MAX_SSE_EVENT_BYTES));
    parser
        .feed(
            b"event: long-event-name-for-capacity\nevent: short\nid: long-identifier-for-capacity\nid: 1\ndata: a\n\n",
        )
        .unwrap();
    let id_cap = parser.id_capacity();
    assert!(id_cap >= "long-identifier-for-capacity".len());

    // Subsequent id update (shorter) reuses id buffer; NUL id is ignored; empty id resets
    parser
        .feed(b"id: 2\nid: bad\0id\ndata: b\n\nid:\ndata: c\n\n")
        .unwrap();
    assert_eq!(parser.id_capacity(), id_cap);

    let events = parser.into_ready_events();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].event, "short");
    assert_eq!(events[0].id, "1");
    assert_eq!(events[0].data, "a");

    assert_eq!(events[1].event, "message");
    assert_eq!(events[1].id, "2");
    assert_eq!(events[1].data, "b");

    assert_eq!(events[2].event, "message");
    assert_eq!(events[2].id, "");
    assert_eq!(events[2].data, "c");
}

#[test]
fn crlf_cr_lf_colon_and_nul_edge_cases() {
    let events = feed_chunks(
        &[
            b":comment line\r\n",
            b"::double colon comment\r",
            b"id: initial\n",
            b"id: \0leading-nul\r\n",
            b"id: trailing-nul\0\r",
            b"data: a:b:c\r\n",
            b"data:no-space\r",
            b"data:  two-spaces\n",
            b"data\n\r",
            b"\ndata: second\r\r",
        ],
        Some(DEFAULT_MAX_SSE_EVENT_BYTES),
    )
    .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].id, "initial");
    assert_eq!(events[0].data, "a:b:c\nno-space\n two-spaces\n");
    assert_eq!(events[1].id, "initial");
    assert_eq!(events[1].data, "second");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn parse_event_stream_with_limit_handles_boxed_and_non_unpin_streams() {
    use futures_util::{StreamExt, stream};

    // BoxByteStream takes the single-box Unpin downcast path
    let boxed: BoxByteStream = Box::pin(stream::iter(vec![Ok(Bytes::from_static(
        b"event: boxed\ndata: ok\n\n",
    ))]));
    let events: Vec<_> = parse_event_stream_with_limit(boxed, Some(DEFAULT_MAX_SSE_EVENT_BYTES))
        .collect()
        .await;
    assert_eq!(events.len(), 1);
    let ev = events[0].as_ref().unwrap();
    assert_eq!(ev.event, "boxed");
    assert_eq!(ev.data, "ok");

    // !Unpin stream::once works identically
    let non_unpin = stream::once(async move { Ok(Bytes::from_static(b"data: once\n\n")) });
    let events: Vec<_> =
        parse_event_stream_with_limit(non_unpin, Some(DEFAULT_MAX_SSE_EVENT_BYTES))
            .collect()
            .await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].as_ref().unwrap().data, "once");
}
