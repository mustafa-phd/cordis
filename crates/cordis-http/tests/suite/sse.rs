use bytes::Bytes;
use cordis_http::{HttpError, HttpErrorCode, HttpResponse, SseConfig, SseEvent};
use futures_util::{StreamExt, stream};
use std::time::Duration;

fn sse_response_from_chunks<I>(chunks: I) -> HttpResponse
where
  I: IntoIterator<Item = Result<Bytes, HttpError>>,
  I::IntoIter: Send + 'static,
{
  HttpResponse::streaming(200, "OK", stream::iter(chunks))
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sse_basic_framing_multiline_event_id_retry_comments_and_bom() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let payload = concat!(
    "\u{FEFF}", ": leading comment\n", "data: first line\n", "data: second line\n", "\n", "event: custom\n", "id: 42\n", "retry: 2500\n", "data:  two leading spaces\n", "data:\ttab preserved\n",
    "data: a:b:c\n", "\n", // Persists id=42; null byte in id must be ignored; invalid retries must be ignored.
    "id: bad\0id\n", "retry:\n", "retry: -5\n", "retry: 100ms\n", "retry: 100 \n", "unknown-field: ignored\n", "data:\n", "\n",
    // Empty `id:` clears last_event_id; `data` without colon dispatches empty string; empty `event:` defaults to "message".
    "id:\n", "event:\n", "data\n", "\n", // Block with no `data:` updates retry & id but does NOT dispatch an event, and resets event type.
    "event: dropped-type\n", "id: 99\n", "retry: 5000\n", "\n", // Next event should have default "message" event type and id="99".
    "data: after-control\n", "\n", // Incomplete trailing event without blank line must be discarded at EOF.
    "data: incomplete-at-eof\n",
  );

  let resp = HttpResponse::new(200, "OK", payload);
  let mut sse = resp.sse();

  let ev1 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev1, SseEvent { event: "message".into(), data: "first line\nsecond line".into(), id: None, retry: None });
  assert_eq!(sse.last_event_id(), None);
  assert_eq!(sse.retry_ms(), None);

  let ev2 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev2, SseEvent { event: "custom".into(), data: " two leading spaces\n\ttab preserved\na:b:c".into(), id: Some("42".into()), retry: Some(2500) });
  assert_eq!(ev2.event_type(), "custom");
  assert_eq!(ev2.retry_duration(), Some(Duration::from_millis(2500)));
  assert_eq!(sse.last_event_id(), Some("42"));
  assert_eq!(sse.retry_ms(), Some(2500));
  assert_eq!(sse.retry(), Some(Duration::from_millis(2500)));

  let ev3 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev3, SseEvent { event: "message".into(), data: String::new(), id: Some("42".into()), retry: None });
  assert_eq!(sse.last_event_id(), Some("42"));
  assert_eq!(sse.retry_ms(), Some(2500));

  let ev4 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev4, SseEvent { event: "message".into(), data: String::new(), id: None, retry: None });
  assert_eq!(sse.last_event_id(), None);

  let ev5 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev5, SseEvent { event: "message".into(), data: "after-control".into(), id: Some("99".into()), retry: None });
  assert_eq!(sse.last_event_id(), Some("99"));
  assert_eq!(sse.retry_ms(), Some(5000));

  assert!(sse.next_event().await.is_none(), "incomplete trailing event must not dispatch at EOF");
  assert!(sse.next_event().await.is_none(), "stream must remain terminated");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sse_chunked_1byte_splits_utf8_bom_and_crlf_boundaries() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let raw = concat!("\u{FEFF}", "event: greet\r\nid: u-1\r\ndata: héllo 🌍 世界\r\n\r\n", "data: bare-cr-1\rdata: bare-cr-2\r\r", "data: lf-only\n\n",);
  let mut chunks: Vec<Result<Bytes, HttpError>> = Vec::new();
  for &b in raw.as_bytes() {
    chunks.push(Ok(Bytes::new()));
    chunks.push(Ok(Bytes::copy_from_slice(&[b])));
  }

  let resp = sse_response_from_chunks(chunks);
  let events: Vec<SseEvent> = resp.sse().map(|r| r.unwrap()).collect().await;
  assert_eq!(
    events,
    vec![
      SseEvent { event: "greet".into(), data: "héllo 🌍 世界".into(), id: Some("u-1".into()), retry: None },
      SseEvent { event: "message".into(), data: "bare-cr-1\nbare-cr-2".into(), id: Some("u-1".into()), retry: None },
      SseEvent { event: "message".into(), data: "lf-only".into(), id: Some("u-1".into()), retry: None },
    ]
  );

  // Only a single leading BOM is stripped; a partial BOM followed by non-BOM bytes is handled cleanly.
  let partial_bom_chunks = vec![Ok(Bytes::from_static(&[0xEF, 0xBB])), Ok(Bytes::from_static(b"\ndata: ok\n\n"))];
  let mut partial_sse = sse_response_from_chunks(partial_bom_chunks).sse();
  let ev = partial_sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev.data, "ok");
  assert!(partial_sse.next_event().await.is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sse_enforces_line_and_event_buffer_limits_and_propagates_errors() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  // 1. Line buffer limit exceeded across split chunks.
  let line_chunks = vec![Ok(Bytes::from_static(b"data: 123456")), Ok(Bytes::from_static(b"78901234567890\n\n"))];
  let mut line_sse = sse_response_from_chunks(line_chunks).sse_with_config(SseConfig::new().with_max_line_bytes(16));
  let err = line_sse.next_event().await.unwrap().unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert!(err.message().contains("max_line_bytes"));
  assert!(line_sse.next_event().await.is_none(), "stream must terminate after line limit error");

  // 2. Event data buffer limit exceeded across multiple `data:` lines.
  let ev_resp = HttpResponse::new(200, "OK", "data: 12345\ndata: 67890\n\n");
  let mut ev_sse = ev_resp.sse_with_config(SseConfig::new().with_max_event_bytes(10));
  let err = ev_sse.next_event().await.unwrap().unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  assert!(err.message().contains("max_event_bytes"));
  assert!(ev_sse.next_event().await.is_none(), "stream must terminate after event limit error");

  // 3. Underlying stream error propagates cleanly after earlier events and terminates the stream.
  let err_chunks =
    vec![Ok(Bytes::from_static(b"data: before-error\n\n")), Err(HttpError::network("GET", "http://example.test/events", "connection reset", None)), Ok(Bytes::from_static(b"data: never-seen\n\n"))];
  let mut err_sse = sse_response_from_chunks(err_chunks).sse();
  assert_eq!(err_sse.next_event().await.unwrap().unwrap().data, "before-error");
  let net_err = err_sse.next_event().await.unwrap().unwrap_err();
  assert_eq!(net_err.code(), Some(HttpErrorCode::NetworkError));
  assert!(err_sse.next_event().await.is_none());
}

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
#[tokio::test]
async fn sse_event_json_decoding() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  #[derive(Debug, PartialEq, serde::Deserialize)]
  struct Payload {
    seq: u32,
    msg: String,
  }
  let resp = HttpResponse::new(200, "OK", "event: tick\ndata: {\"seq\":7,\"msg\":\"hi\"}\n\ndata: not-json\n\n");
  let mut sse = resp.sse();
  let ev1 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev1.json::<Payload>().unwrap(), Payload { seq: 7, msg: "hi".into() });
  let ev2 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev2.json::<Payload>().unwrap_err().code(), Some(HttpErrorCode::DecodeError));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sse_real_http_streaming_over_tcp() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::HttpConfig;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use tokio::sync::Notify;

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let send_second = std::sync::Arc::new(Notify::new());
  let send_second_srv = std::sync::Arc::clone(&send_second);

  let srv = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.unwrap();
    let mut req_buf = [0u8; 1024];
    let _ = sock.read(&mut req_buf).await.unwrap();
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
    sock.write_all(head.as_bytes()).await.unwrap();

    let chunk1 = b"event: open\nid: 1\ndata: first\n\n";
    sock.write_all(format!("{:x}\r\n", chunk1.len()).as_bytes()).await.unwrap();
    sock.write_all(chunk1).await.unwrap();
    sock.write_all(b"\r\n").await.unwrap();
    sock.flush().await.unwrap();

    // Wait until client has already received event 1 before sending event 2 (proves true streaming).
    send_second_srv.notified().await;
    let chunk2 = b"data: second\n\n";
    sock.write_all(format!("{:x}\r\n", chunk2.len()).as_bytes()).await.unwrap();
    sock.write_all(chunk2).await.unwrap();
    sock.write_all(b"\r\n0\r\n\r\n").await.unwrap();
    sock.flush().await.unwrap();
  });

  let (ctx, http) = crate::common::single_worker_http(HttpConfig::new().block_private_ips(false));
  let resp = http.get(format!("http://{addr}/events")).send().await.unwrap();
  assert_eq!(resp.status, 200);
  let mut sse = resp.sse();

  let ev1 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev1, SseEvent { event: "open".into(), data: "first".into(), id: Some("1".into()), retry: None });
  send_second.notify_one();

  let ev2 = sse.next_event().await.unwrap().unwrap();
  assert_eq!(ev2, SseEvent { event: "message".into(), data: "second".into(), id: Some("1".into()), retry: None });
  assert!(sse.next_event().await.is_none());

  srv.await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sse_exempts_implicit_default_max_body_bytes_and_honors_explicit_limit() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{DEFAULT_MAX_BODY_BYTES, HttpConfig};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  // Build one 64 KiB SSE chunk (64 events x 1024 bytes = 65536 bytes).
  let mut unit_event = Vec::with_capacity(1024);
  unit_event.extend_from_slice(b"data: ");
  unit_event.resize(1022, b'a');
  unit_event.extend_from_slice(b"\n\n");
  let mut chunk_64k = Vec::with_capacity(64 * 1024);
  for _ in 0..64 {
    chunk_64k.extend_from_slice(&unit_event);
  }
  let chunk_count = (DEFAULT_MAX_BODY_BYTES / chunk_64k.len()) + 2; // 64 MiB + 128 KiB
  let expected_events = chunk_count * 64;
  let frame_64k = {
    let mut f = format!("{:x}\r\n", chunk_64k.len()).into_bytes();
    f.extend_from_slice(&chunk_64k);
    f.extend_from_slice(b"\r\n");
    std::sync::Arc::new(f)
  };

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let frame_srv = std::sync::Arc::clone(&frame_64k);
  let srv = tokio::spawn(async move {
    // Serve 4 sequential connections:
    // 1) default SSE (>64 MiB)
    // 2) sse_with_config (>64 MiB)
    // 3) explicit max_body_bytes on SSE (aborts early)
    // 4) non-SSE stream() with default settings (aborts at 64 MiB)
    for _ in 0..4 {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut req_buf = [0u8; 1024];
      let _ = sock.read(&mut req_buf).await.unwrap();
      let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      if sock.write_all(head).await.is_err() {
        continue;
      }
      let mut ok = true;
      for _ in 0..chunk_count {
        if sock.write_all(&frame_srv).await.is_err() {
          ok = false;
          break;
        }
      }
      if ok {
        let _ = sock.write_all(b"0\r\n\r\n").await;
        let _ = sock.flush().await;
      }
    }
  });

  let (ctx, http) = crate::common::single_worker_http(HttpConfig::new().block_private_ips(false));
  let url = format!("http://{addr}/events");

  // 1) Default client + HttpResponse::sse streams past DEFAULT_MAX_BODY_BYTES (64 MiB).
  let resp = http.get(&url).send().await.unwrap();
  let mut sse = resp.sse();
  let mut count = 0usize;
  while let Some(ev) = sse.next_event().await {
    assert_eq!(ev.unwrap().data.len(), 1016);
    count += 1;
  }
  assert_eq!(count, expected_events);

  // 2) Default client + HttpResponse::sse_with_config also streams past 64 MiB.
  let resp2 = http.get(&url).send().await.unwrap();
  let mut sse2 = resp2.sse_with_config(SseConfig::new());
  let mut count2 = 0usize;
  while let Some(ev) = sse2.next_event().await {
    let _ = ev.unwrap();
    count2 += 1;
  }
  assert_eq!(count2, expected_events);

  // 3) Explicit caller max_body_bytes is still enforced on SSE streams.
  let resp3 = http.get(&url).max_body_bytes(4096).send().await.unwrap();
  let mut sse3 = resp3.sse();
  let mut hit_too_large = false;
  while let Some(item) = sse3.next_event().await {
    if let Err(e) = item {
      assert_eq!(e.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
      hit_too_large = true;
      break;
    }
  }
  assert!(hit_too_large, "expected explicit max_body_bytes to terminate SSE stream");

  // 4) Non-SSE reader (stream()) on default client still enforces DEFAULT_MAX_BODY_BYTES.
  let resp4 = http.get(&url).send().await.unwrap();
  let mut raw_stream = resp4.stream();
  let mut raw_hit_too_large = false;
  while let Some(item) = raw_stream.next().await {
    if let Err(e) = item {
      assert_eq!(e.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
      raw_hit_too_large = true;
      break;
    }
  }
  assert!(raw_hit_too_large, "expected non-SSE stream() to enforce default 64 MiB cap");

  srv.await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn sse_compressed_event_stream_exempts_default_limit_and_enforces_ratio() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{CompressionEncoding, DEFAULT_MAX_BODY_BYTES, HttpConfig, codec::compress_stream};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  // Generate 64 KiB of pseudo-random hex SSE events so gzip compression ratio stays well under 100x.
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
  let mut make_chunk = move || -> Bytes {
    let mut out = Vec::with_capacity(64 * 1024);
    for _ in 0..64 {
      out.extend_from_slice(b"data: ");
      for _ in 0..1016 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(HEX[(state as usize) & 0x0f]);
      }
      out.extend_from_slice(b"\n\n");
    }
    Bytes::from(out)
  };
  let chunk_count = (DEFAULT_MAX_BODY_BYTES / (64 * 1024)) + 2; // 64 MiB + 128 KiB
  let expected_events = chunk_count * 64;
  // Pre-build 8 distinct incompressible 64 KiB chunks to cycle through cheaply.
  let pool: std::sync::Arc<Vec<Bytes>> = std::sync::Arc::new((0..8).map(|_| make_chunk()).collect());

  // Highly compressible SSE bomb (~2 MiB of zeros in a single gzip stream -> ratio > 500x > 100x).
  let bomb_raw = {
    let mut b = Vec::with_capacity(2 * 1024 * 1024);
    b.extend_from_slice(b"data: ");
    b.resize(2 * 1024 * 1024 - 2, b'0');
    b.extend_from_slice(b"\n\n");
    cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, &b).unwrap()
  };

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let pool_srv = std::sync::Arc::clone(&pool);
  let srv = tokio::spawn(async move {
    // Connection 1: >64 MiB gzipped text/event-stream (low ratio)
    {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut req_buf = [0u8; 1024];
      let _ = sock.read(&mut req_buf).await.unwrap();
      let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      sock.write_all(head).await.unwrap();
      let raw_chunks = stream::iter((0..chunk_count).map(move |i| Ok::<Bytes, std::io::Error>(pool_srv[i % pool_srv.len()].clone())));
      let mut gz_stream = compress_stream(CompressionEncoding::Gzip, raw_chunks, 16 * 1024, std::convert::identity);
      while let Some(Ok(part)) = gz_stream.next().await {
        if part.is_empty() {
          continue;
        }
        if sock.write_all(format!("{:x}\r\n", part.len()).as_bytes()).await.is_err() || sock.write_all(&part).await.is_err() || sock.write_all(b"\r\n").await.is_err() {
          break;
        }
      }
      let _ = sock.write_all(b"0\r\n\r\n").await;
      let _ = sock.flush().await;
    }
    // Connection 2: gzipped text/event-stream decompression bomb (exceeds max_decompression_ratio)
    {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut req_buf = [0u8; 1024];
      let _ = sock.read(&mut req_buf).await.unwrap();
      let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bomb_raw.len());
      let _ = sock.write_all(head.as_bytes()).await;
      let _ = sock.write_all(&bomb_raw).await;
      let _ = sock.flush().await;
    }
  });

  let (ctx, http) = crate::common::single_worker_http(HttpConfig::new().block_private_ips(false));
  let url = format!("http://{addr}/gz-events");

  // 1) Compressed text/event-stream with default settings streams past 64 MiB.
  let resp = http.get(&url).send().await.unwrap();
  let mut sse = resp.sse();
  let mut count = 0usize;
  while let Some(ev) = sse.next_event().await {
    assert_eq!(ev.unwrap().data.len(), 1016);
    count += 1;
  }
  assert_eq!(count, expected_events);

  // 2) Decompression-ratio bomb on text/event-stream is still rejected with DecodeError.
  let bomb_resp = http.get(&url).send().await.unwrap();
  let mut bomb_sse = bomb_resp.sse();
  let err = bomb_sse.next_event().await.expect("expected ratio error").unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

  srv.await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sse_differential_random_chunk_splits_match_single_buffer() {
  struct SplitMix64(u64);
  impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
      self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
      let mut z = self.0;
      z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
      z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
      z ^ (z >> 31)
    }
    fn next_range(&mut self, upper: usize) -> usize {
      (self.next_u64() as usize) % upper
    }
  }

  let seed = std::env::var("CORDIS_DIFF_SEED").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0x55E0_D1FF_2026_0401);
  let mut rng = SplitMix64(seed);
  let eols = ["\n", "\r\n", "\r"];
  let words = ["alpha", "héllo", "🌍", "世界", "a:b:c", " leading", "\ttab", ""];

  for case in 0..600usize {
    let mut raw = String::new();
    if rng.next_range(2) == 0 {
      raw.push('\u{FEFF}');
    }
    let blocks = 1 + rng.next_range(6);
    for b in 0..blocks {
      let eol = eols[rng.next_range(eols.len())];
      if rng.next_range(3) == 0 {
        raw.push_str(": comment ");
        raw.push_str(words[rng.next_range(words.len())]);
        raw.push_str(eol);
      }
      match rng.next_range(4) {
        0 => raw.push_str(&format!("event: ev-{b}{eol}")),
        1 => raw.push_str(&format!("event:{eol}")),
        _ => {}
      }
      match rng.next_range(4) {
        0 => raw.push_str(&format!("id: id-{case}-{b}{eol}")),
        1 => raw.push_str(&format!("id: bad\0id{eol}")),
        2 => raw.push_str(&format!("id:{eol}")),
        _ => {}
      }
      match rng.next_range(4) {
        0 => raw.push_str(&format!("retry: {}{eol}", rng.next_range(10_000))),
        1 => raw.push_str(&format!("retry: -1{eol}")),
        2 => raw.push_str(&format!("retry: 12ms{eol}")),
        _ => {}
      }
      let data_lines = rng.next_range(4);
      for _ in 0..data_lines {
        let eol_d = eols[rng.next_range(eols.len())];
        match rng.next_range(3) {
          0 => raw.push_str(&format!("data: {}{eol_d}", words[rng.next_range(words.len())])),
          1 => raw.push_str(&format!("data:{}{eol_d}", words[rng.next_range(words.len())])),
          _ => raw.push_str(&format!("data{eol_d}")),
        }
      }
      if rng.next_range(3) == 0 {
        raw.push_str(&format!("x-ignored: val{eol}"));
      }
      raw.push_str(eols[rng.next_range(eols.len())]);
    }
    if rng.next_range(2) == 0 {
      raw.push_str("data: trailing-without-blank-line\n");
    }

    let mut ref_sse = HttpResponse::new(200, "OK", raw.clone()).sse();
    let mut ref_events = Vec::new();
    while let Some(ev) = ref_sse.next_event().await {
      ref_events.push(ev.unwrap_or_else(|e| panic!("seed={seed} case={case} ref error: {e}")));
    }
    let ref_last_id = ref_sse.last_event_id().map(str::to_owned);
    let ref_retry = ref_sse.retry_ms();

    let bytes = raw.as_bytes();
    let mut chunks: Vec<Result<Bytes, HttpError>> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
      if rng.next_range(5) == 0 {
        chunks.push(Ok(Bytes::new()));
      }
      let max_step = (bytes.len() - pos).min(11);
      let step = 1 + rng.next_range(max_step);
      chunks.push(Ok(Bytes::copy_from_slice(&bytes[pos..pos + step])));
      pos += step;
    }

    let mut split_sse = sse_response_from_chunks(chunks).sse();
    let mut split_events = Vec::new();
    while let Some(ev) = split_sse.next_event().await {
      split_events.push(ev.unwrap_or_else(|e| panic!("seed={seed} case={case} split error: {e}")));
    }
    assert_eq!(split_events, ref_events, "SSE event mismatch for seed={seed} case={case}");
    assert_eq!(split_sse.last_event_id().map(str::to_owned), ref_last_id, "SSE last_event_id mismatch for seed={seed} case={case}");
    assert_eq!(split_sse.retry_ms(), ref_retry, "SSE retry_ms mismatch for seed={seed} case={case}");
  }
}
