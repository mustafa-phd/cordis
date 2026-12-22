use std::time::Duration;

use cordis_server::http_util::{JsonValue, from_json_slice};
use cordis_server::sse::*;
use serde::Serialize;

#[test]
fn encodes_single_and_multi_line_events_and_comments() {
    let bytes = SseEvent::new()
        .comment("greeting")
        .id("42")
        .unwrap()
        .event("update")
        .unwrap()
        .retry(Duration::from_millis(2500))
        .data("line1\nline2\r\nline3\rline4")
        .into_bytes();

    assert_eq!(
        bytes.as_ref(),
        b": greeting\nid: 42\nevent: update\nretry: 2500\ndata: line1\ndata: line2\ndata: line3\ndata: line4\n\n"
    );
}

#[test]
fn encodes_empty_data_trailing_newline_and_leading_space() {
    assert_eq!(
        SseEvent::new().data("").into_bytes().as_ref(),
        b"data: \n\n"
    );
    assert_eq!(
        SseEvent::new().data("a\n").into_bytes().as_ref(),
        b"data: a\ndata: \n\n"
    );
    assert_eq!(
        SseEvent::new().data(" leading").into_bytes().as_ref(),
        b"data:  leading\n\n"
    );
    assert_eq!(SseEvent::new().comment("").into_bytes().as_ref(), b":\n\n");
    assert_eq!(
        SseEvent::new().comment("a\nb").into_bytes().as_ref(),
        b": a\n: b\n\n"
    );
}

#[test]
fn encodes_json_data_and_propagates_serialization_errors() {
    #[derive(Serialize)]
    struct Payload<'a> {
        seq: u64,
        msg: &'a str,
    }

    let bytes = SseEvent::new()
        .event("token")
        .unwrap()
        .json_data(&Payload {
            seq: 7,
            msg: "hello\nworld",
        })
        .unwrap()
        .into_bytes();

    let text = std::str::from_utf8(&bytes).expect("valid utf8");
    assert!(text.starts_with("event: token\ndata: "));
    assert!(text.ends_with("\n\n"));
    let json_line = text
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("data line");
    let parsed: JsonValue = from_json_slice(json_line.as_bytes()).expect("valid json");
    assert_eq!(parsed["seq"], 7);
    assert_eq!(parsed["msg"], "hello\nworld");

    struct FailingSerialize;
    impl Serialize for FailingSerialize {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("boom"))
        }
    }
    let err = SseEvent::new().json_data(&FailingSerialize).unwrap_err();
    assert!(matches!(err, SseError::JsonSerialize(_)));
}

#[test]
fn rejects_forbidden_control_characters_in_event_and_id_without_panicking() {
    for bad_event in ["bad\rname", "bad\nname", "bad\r\nname", "\n", "\r"] {
        assert_eq!(
            SseEvent::new().event(bad_event).unwrap_err(),
            SseError::InvalidEventName
        );
    }
    for bad_id in ["bad\rid", "bad\nid", "bad\0id", "a\r\nb", "\0"] {
        assert_eq!(
            SseEvent::new().id(bad_id).unwrap_err(),
            SseError::InvalidEventId
        );
    }
    // Empty id and empty event are valid per WHATWG SSE.
    assert!(SseEvent::new().id("").is_ok());
    assert!(SseEvent::new().event("").is_ok());
}

#[test]
fn keep_alive_pre_encodes_comment_bytes() {
    let default_ka = SseKeepAlive::default();
    assert_eq!(
        default_ka.interval_duration(),
        DEFAULT_SSE_KEEP_ALIVE_INTERVAL
    );
    assert_eq!(default_ka.comment_bytes().as_ref(), b":\n\n");

    let custom = SseKeepAlive::new()
        .interval(Duration::from_secs(5))
        .text("ping");
    assert_eq!(custom.interval_duration(), Duration::from_secs(5));
    assert_eq!(custom.comment_bytes().as_ref(), b": ping\n\n");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sse_stream_emits_keep_alive_when_idle_and_closes_cleanly() {
    use futures_util::StreamExt;
    use std::convert::Infallible;
    use tokio::sync::mpsc;

    let (tx, mut rx) = mpsc::channel::<Result<SseEvent, Infallible>>(4);
    let inner = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
    let mut sse = SseStream::new(
        inner,
        SseKeepAlive::new()
            .interval(Duration::from_millis(25))
            .text("keep-alive"),
    );

    // Idle -> emits keep-alive comment frame.
    let heartbeat = tokio::time::timeout(Duration::from_secs(1), sse.next())
        .await
        .expect("heartbeat before timeout")
        .expect("stream open")
        .expect("ok heartbeat");
    assert_eq!(heartbeat.as_ref(), b": keep-alive\n\n");

    // Send a real event -> emitted immediately.
    tx.send(Ok(SseEvent::new().id("1").unwrap().data("hello")))
        .await
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(1), sse.next())
        .await
        .expect("event before timeout")
        .expect("stream open")
        .expect("ok event");
    assert_eq!(frame.as_ref(), b"id: 1\ndata: hello\n\n");

    // Drop sender -> stream terminates cleanly.
    drop(tx);
    let end = tokio::time::timeout(Duration::from_secs(1), sse.next())
        .await
        .expect("close before timeout");
    assert!(end.is_none());
}
