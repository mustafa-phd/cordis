#![cfg(not(target_arch = "wasm32"))]

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
use cordis_http::event_stream::{ServerSentEvent, parse_event_stream};
use cordis_server::{
    CompressionConfig, CompressionEncoding, InjectRequest, RouteOptions, SSE_CONTENT_TYPE, Server,
    ServerConfig, SseError, SseEvent, SseKeepAlive, SseStream,
};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TokenChunk {
    seq: u64,
    text: String,
}

#[tokio::test]
async fn sse_event_round_trips_through_whatwg_sse_parser() {
    let payload = TokenChunk {
        seq: 3,
        text: "hello \"world\"\nnext".to_owned(),
    };

    let frames = vec![
        // Single-line data with default event type ("message")
        SseEvent::new().data("simple message").into_bytes(),
        // Multi-line data (\n, \r\n, \r), comment, event, id, retry
        SseEvent::new()
            .comment("ignored comment\nsecond comment line")
            .id("evt-10")
            .unwrap()
            .event("custom-update")
            .unwrap()
            .retry(Duration::from_millis(3500))
            .data("alpha\nbeta\r\ngamma\rdelta")
            .into_bytes(),
        // Comment-only keep-alive frame (must not dispatch an event)
        SseKeepAlive::new()
            .text("heartbeat")
            .comment_bytes()
            .clone(),
        // JSON payload with preserved last-event-id when id is omitted
        SseEvent::new()
            .event("token")
            .unwrap()
            .json_data(&payload)
            .unwrap()
            .into_bytes(),
        // Empty data and leading space preservation
        SseEvent::new()
            .id("evt-11")
            .unwrap()
            .data(" leading")
            .into_bytes(),
    ];

    let byte_stream = stream::iter(frames.into_iter().map(Ok::<Bytes, cordis_http::HttpError>));
    let parsed: Vec<ServerSentEvent> = parse_event_stream(byte_stream)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("WHATWG SseParser parses all frames");

    assert_eq!(parsed.len(), 4);

    assert_eq!(
        parsed[0],
        ServerSentEvent {
            event: "message".to_owned(),
            data: "simple message".to_owned(),
            id: String::new(),
            retry: None,
        }
    );

    assert_eq!(
        parsed[1],
        ServerSentEvent {
            event: "custom-update".to_owned(),
            data: "alpha\nbeta\ngamma\ndelta".to_owned(),
            id: "evt-10".to_owned(),
            retry: Some(3500),
        }
    );

    assert_eq!(parsed[2].event, "token");
    assert_eq!(parsed[2].id, "evt-10");
    assert_eq!(parsed[2].retry, None);
    let decoded: TokenChunk = serde_json::from_str(&parsed[2].data).expect("valid json payload");
    assert_eq!(decoded, payload);

    assert_eq!(
        parsed[3],
        ServerSentEvent {
            event: "message".to_owned(),
            data: " leading".to_owned(),
            id: "evt-11".to_owned(),
            retry: None,
        }
    );
}

#[test]
fn sse_event_rejects_control_characters_without_panicking() {
    assert_eq!(
        SseEvent::new().event("bad\revent"),
        Err(SseError::InvalidEventName)
    );
    assert_eq!(
        SseEvent::new().event("bad\nevent"),
        Err(SseError::InvalidEventName)
    );
    assert_eq!(SseEvent::new().id("bad\rid"), Err(SseError::InvalidEventId));
    assert_eq!(SseEvent::new().id("bad\nid"), Err(SseError::InvalidEventId));
    assert_eq!(SseEvent::new().id("bad\0id"), Err(SseError::InvalidEventId));
}

#[tokio::test]
async fn sse_route_sets_headers_preserves_overrides_reads_last_event_id_and_bypasses_compression() {
    let ctx = Context::new();
    let config = ServerConfig {
        compression: CompressionConfig {
            enabled: true,
            threshold: 1, // Force compression for all eligible responses
            encodings: vec![CompressionEncoding::Gzip, CompressionEncoding::Br],
            ..CompressionConfig::default()
        },
        ..ServerConfig::default()
    };
    let server = Server::new_in_memory(&ctx, config).expect("in-memory server");

    server
        .get(
            &ctx,
            "/events",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let resume_from = req.last_event_id().unwrap_or_else(|| "none".to_owned());
                    let big_payload = "x".repeat(256);
                    let events = stream::iter([
                        Ok::<_, Infallible>(
                            SseEvent::new()
                                .id("100")
                                .unwrap()
                                .event("resumed")
                                .unwrap()
                                .data(format!("from={resume_from}")),
                        ),
                        Ok(SseEvent::new().data(big_payload)),
                    ]);
                    res.sse(events);
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/events-custom",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("content-type", "text/event-stream; charset=utf-8")
                        .set_header("cache-control", "no-store")
                        .set_header("x-accel-buffering", "yes");
                    let events =
                        stream::iter([Ok::<_, Infallible>(SseEvent::new().data("custom-headers"))]);
                    res.sse_with_keep_alive(
                        events,
                        SseKeepAlive::new().interval(Duration::from_secs(30)),
                    );
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Default SSE headers, Last-Event-ID lookup, and compression bypass even with Accept-Encoding: gzip, br.
    let resp = server
        .inject(
            InjectRequest::get("/events")
                .header("Last-Event-ID", "99")
                .header("Accept-Encoding", "gzip, br"),
        )
        .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("content-type").as_deref(),
        Some(SSE_CONTENT_TYPE)
    );
    assert_eq!(
        resp.headers().get("cache-control").as_deref(),
        Some("no-cache")
    );
    assert_eq!(
        resp.headers().get("x-accel-buffering").as_deref(),
        Some("no")
    );
    assert_eq!(
        resp.headers().get("content-encoding"),
        None,
        "text/event-stream must bypass dynamic compression"
    );

    let body_bytes = Bytes::copy_from_slice(resp.body());
    let parsed: Vec<ServerSentEvent> = parse_event_stream(stream::once(async move {
        Ok::<Bytes, cordis_http::HttpError>(body_bytes)
    }))
    .collect::<Vec<_>>()
    .await
    .into_iter()
    .collect::<Result<Vec<_>, _>>()
    .expect("valid uncompressed SSE body");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].id, "100");
    assert_eq!(parsed[0].event, "resumed");
    assert_eq!(parsed[0].data, "from=99");
    assert_eq!(parsed[1].data.len(), 256);

    // Caller-supplied headers are preserved for sse_with_keep_alive as well.
    let custom_resp = server
        .inject(InjectRequest::get("/events-custom").header("Accept-Encoding", "gzip"))
        .await;
    assert_eq!(custom_resp.status(), 200);
    assert_eq!(
        custom_resp.headers().get("content-type").as_deref(),
        Some("text/event-stream; charset=utf-8")
    );
    assert_eq!(
        custom_resp.headers().get("cache-control").as_deref(),
        Some("no-store")
    );
    assert_eq!(
        custom_resp.headers().get("x-accel-buffering").as_deref(),
        Some("yes")
    );
    assert_eq!(custom_resp.headers().get("content-encoding"), None);
    assert_eq!(custom_resp.text(), "data: custom-headers\n\n");
}

#[tokio::test]
async fn sse_stream_emits_keep_alive_after_idle_and_terminates_on_inner_close() {
    let (tx, mut rx) = mpsc::channel::<Result<SseEvent, Infallible>>(4);
    let inner = stream::poll_fn(move |cx| rx.poll_recv(cx));
    let mut sse = SseStream::new(
        inner,
        SseKeepAlive::new()
            .interval(Duration::from_millis(30))
            .text("ping"),
    );

    let first_tick = tokio::time::timeout(Duration::from_secs(1), sse.next())
        .await
        .expect("keep-alive tick")
        .expect("stream open")
        .expect("ok");
    assert_eq!(first_tick.as_ref(), b": ping\n\n");

    tx.send(Ok(SseEvent::new().event("msg").unwrap().data("live")))
        .await
        .unwrap();
    let event_chunk = tokio::time::timeout(Duration::from_secs(1), sse.next())
        .await
        .expect("event chunk")
        .expect("stream open")
        .expect("ok");
    assert_eq!(event_chunk.as_ref(), b"event: msg\ndata: live\n\n");

    drop(tx);
    let closed = tokio::time::timeout(Duration::from_secs(1), sse.next())
        .await
        .expect("clean close");
    assert!(closed.is_none());
}
