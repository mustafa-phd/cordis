use std::time::Duration;

use cordis_core::Context;
use cordis_http::{Http, HttpConfig, SseEvent};
use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;

use crate::common::{read_http_request_head, spawn_raw_server};

async fn send_chunked_sse(socket: &mut tokio::net::TcpStream, chunks: &[&[u8]]) {
  let _ = read_http_request_head(socket).await;
  let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
  let _ = socket.write_all(head.as_bytes()).await;
  for chunk in chunks {
    if chunk.is_empty() {
      continue;
    }
    let header = format!("{:x}\r\n", chunk.len());
    let _ = socket.write_all(header.as_bytes()).await;
    let _ = socket.write_all(chunk).await;
    let _ = socket.write_all(b"\r\n").await;
    let _ = socket.flush().await;
    tokio::time::sleep(Duration::from_millis(2)).await;
  }
  let _ = socket.write_all(b"0\r\n\r\n").await;
  let _ = socket.shutdown().await;
}

#[tokio::test]
async fn sse_stream_parses_bom_split_chunks_multiline_comments_ids_retry_and_mixed_line_endings() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (base, srv) = spawn_raw_server(|mut socket| async move {
    // Deliberately split across UTF-8 BOM, multi-byte UTF-8 emoji, CRLF boundaries,
    // comments, single leading space stripping, multi-line data, event/id/retry,
    // invalid retry, NUL id, empty-data blank-line skip, empty `data:` value,
    // and an incomplete trailing event without a blank line.
    let raw_chunks: &[&[u8]] = &[
      // Split UTF-8 BOM (0xEF, 0xBB, 0xBF) across two chunks
      &[0xEF, 0xBB],
      &[0xBF],
      // Comment line + empty-data event block (must be skipped, event type reset)
      b": keep-alive comment\r\nevent: ignored_without_data\n\n",
      // Event 1: custom event, id, retry, multi-line data, single-space stripping, mixed CRLF/CR/LF
      b"event: update\r",
      b"\nid: 42\r",
      b"retry: 2500\ndata: first line\r\ndata:  leading-space-preserved\rdata:caf",
      // Split multi-byte UTF-8 character 'é' (0xC3 0xA9) across chunks
      &[0xC3],
      &[0xA9],
      b"\r",
      b"\n\r\n",
      // Event 2: invalid retry ignored, NUL id ignored (keeps last_event_id = "42"), default event = "message"
      b"retry: 12ms\nretry: -5\nretry: \nid: bad\0id\ndata: {\"ok\":true}\n\n",
      // Event 3: empty `data:` value dispatches empty string, empty `id:` clears last_event_id
      b"id:\ndata:\n\n",
      // Event 4: bare `data` without colon dispatches empty string
      b"data\n\n",
      // Incomplete trailing event without blank line: must be discarded at EOF
      b"event: dangling\nid: 999\ndata: never-dispatched",
    ];
    send_chunked_sse(&mut socket, raw_chunks).await;
  })
  .await;

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig { base_url: Some(base), ..Default::default() }).unwrap();
  let resp = http.get("/events").send().await.unwrap();
  let mut stream = resp.sse();

  let ev1 = stream.next().await.unwrap().unwrap();
  assert_eq!(ev1, SseEvent { event: "update".into(), data: "first line\n leading-space-preserved\ncafé".into(), id: Some("42".into()), retry: Some(2500) });
  assert_eq!(stream.last_event_id(), "42");
  assert_eq!(stream.retry_ms(), Some(2500));

  let ev2 = stream.next().await.unwrap().unwrap();
  assert_eq!(ev2.event, "message");
  assert_eq!(ev2.data, "{\"ok\":true}");
  assert_eq!(ev2.id.as_deref(), Some("42"), "id containing NUL must be ignored");
  assert_eq!(ev2.retry, None, "invalid retry values must be ignored");
  let parsed: serde_json::Value = ev2.json().unwrap();
  assert_eq!(parsed["ok"], serde_json::json!(true));
  assert_eq!(stream.last_event_id(), "42");
  assert_eq!(stream.retry_ms(), Some(2500));

  let ev3 = stream.next().await.unwrap().unwrap();
  assert_eq!(ev3, SseEvent { event: "message".into(), data: String::new(), id: None, retry: None });
  assert_eq!(stream.last_event_id(), "");

  let ev4 = stream.next().await.unwrap().unwrap();
  assert_eq!(ev4, SseEvent { event: "message".into(), data: String::new(), id: None, retry: None });

  assert!(stream.next().await.is_none(), "incomplete trailing event at EOF must be discarded");
  assert_eq!(stream.last_event_id(), "", "uncommitted id at EOF must not update last_event_id");

  srv.abort();
}

#[tokio::test]
async fn sse_stream_handles_single_byte_chunks_over_real_http() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (base, srv) = spawn_raw_server(|mut socket| async move {
    let payload = b"\xEF\xBB\xBF:comment\r\nid: 1\r\ndata: hello\r\ndata: world\r\n\r\n";
    let byte_slices: Vec<&[u8]> = payload.chunks(1).collect();
    send_chunked_sse(&mut socket, &byte_slices).await;
  })
  .await;

  let ctx = Context::new();
  let http = Http::register(&ctx, HttpConfig { base_url: Some(base), ..Default::default() }).unwrap();
  let resp = http.get("/byte-by-byte").send().await.unwrap();
  let mut stream = resp.sse_stream();

  let ev = stream.next().await.unwrap().unwrap();
  assert_eq!(ev, SseEvent { event: "message".into(), data: "hello\nworld".into(), id: Some("1".into()), retry: None });
  assert_eq!(stream.last_event_id(), "1");
  assert!(stream.next().await.is_none());

  srv.abort();
}
