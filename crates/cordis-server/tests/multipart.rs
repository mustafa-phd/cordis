use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use cordis_server::{
    BodyLimit, BoxByteStream, FormData, Headers, MultipartLimits, Request, ServerError,
    encode_form_data,
};
use futures_util::stream;

fn make_chunked_request(
    content_type: &str,
    payload: Vec<u8>,
    chunk_size: usize,
    body_limit: BodyLimit,
) -> Request {
    let mut headers = Headers::new();
    headers.set("content-type", content_type);
    let chunks: Vec<Result<Bytes, ServerError>> = payload
        .chunks(chunk_size)
        .map(|slice| Ok(Bytes::copy_from_slice(slice)))
        .collect();
    let byte_stream: BoxByteStream = Box::pin(stream::iter(chunks));
    Request::from_stream("POST", "/upload", headers, byte_stream, body_limit)
}

#[tokio::test]
async fn streams_10_mib_payload_in_1_kib_chunks_without_buffering_full_body() {
    const TOTAL_FILE_BYTES: usize = 10 * 1024 * 1024;
    const CHUNK_SIZE: usize = 1024;
    const BOUNDARY: &str = "----cordis-stream-10mib-boundary";

    let prefix = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nlarge-video\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"video.bin\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    let suffix = format!("\r\n--{BOUNDARY}--\r\n").into_bytes();

    // Compute expected BLAKE3 hash without ever holding 10 MiB in RAM at once.
    let mut expected_hasher = blake3::Hasher::new();
    let mut pattern_block = [0u8; CHUNK_SIZE];
    for i in 0..(TOTAL_FILE_BYTES / CHUNK_SIZE) {
        let fill = (i % 251) as u8;
        pattern_block.fill(fill);
        expected_hasher.update(&pattern_block);
    }
    let expected_hash = expected_hasher.finalize();

    // Lazy async stream producing 1 KiB chunks on demand and tracking how many chunks
    // have been produced so far.
    let produced_chunks = Arc::new(AtomicUsize::new(0));
    let produced_counter = Arc::clone(&produced_chunks);
    let total_file_chunks = TOTAL_FILE_BYTES / CHUNK_SIZE;

    let mut stage = 0usize;
    let body_stream: BoxByteStream = Box::pin(stream::poll_fn(move |_cx| {
        if stage == 0 {
            stage = 1;
            produced_counter.fetch_add(1, Ordering::Relaxed);
            return std::task::Poll::Ready(Some(Ok(Bytes::copy_from_slice(&prefix))));
        }
        let file_idx = stage - 1;
        if file_idx < total_file_chunks {
            stage += 1;
            produced_counter.fetch_add(1, Ordering::Relaxed);
            let fill = (file_idx % 251) as u8;
            return std::task::Poll::Ready(Some(Ok(Bytes::from(vec![fill; CHUNK_SIZE]))));
        }
        if file_idx == total_file_chunks {
            stage += 1;
            produced_counter.fetch_add(1, Ordering::Relaxed);
            return std::task::Poll::Ready(Some(Ok(Bytes::copy_from_slice(&suffix))));
        }
        std::task::Poll::Ready(None)
    }));

    let mut headers = Headers::new();
    headers.set(
        "content-type",
        format!("multipart/form-data; boundary={BOUNDARY}"),
    );
    let req = Request::from_stream(
        "POST",
        "/upload",
        headers,
        body_stream,
        BodyLimit::Bytes(16 * 1024 * 1024),
    );

    let limits = MultipartLimits::default().with_max_file_bytes(Some(12 * 1024 * 1024));
    let mut mp = req
        .multipart_with_limits(limits)
        .await
        .expect("multipart init");

    // First field: text
    let field1 = mp.next_field().await.expect("field1 ok").expect("field1");
    assert_eq!(field1.name(), Some("title"));
    assert_eq!(field1.file_name(), None);
    assert_eq!(field1.text().await.expect("text ok"), "large-video");

    // Second field: 10 MiB binary file streamed incrementally
    let mut field2 = mp.next_field().await.expect("field2 ok").expect("field2");
    assert_eq!(field2.name(), Some("file"));
    assert_eq!(field2.file_name(), Some("video.bin"));
    assert_eq!(field2.content_type(), Some("application/octet-stream"));

    let mut actual_hasher = blake3::Hasher::new();
    let mut total_read = 0usize;
    let mut chunks_read = 0usize;
    let mut saw_incremental_progress = false;

    while let Some(chunk) = field2.chunk().await.expect("chunk ok") {
        actual_hasher.update(&chunk);
        total_read += chunk.len();
        chunks_read += 1;
        // Verify we are receiving chunks long before the full 10 MiB stream has been produced.
        if chunks_read == 10 && produced_chunks.load(Ordering::Relaxed) < 100 {
            saw_incremental_progress = true;
        }
    }

    assert!(
        saw_incremental_progress,
        "expected incremental streaming before full 10 MiB payload was produced"
    );
    assert_eq!(total_read, TOTAL_FILE_BYTES);
    assert_eq!(actual_hasher.finalize(), expected_hash);
    assert!(mp.next_field().await.expect("eof ok").is_none());
}

#[tokio::test]
async fn boundary_delimiters_split_across_arbitrary_chunks_parse_identically() {
    let mut src = FormData::new();
    src.append_text("first", "hello\r\nworld");
    src.append_file(
        "bin",
        "sample.bin",
        "application/octet-stream",
        b"prefix--partial-boundary\r\n--not-the-boundary\r\ndata".to_vec(),
    );
    src.append_text("empty", "");
    src.append_text("last", "tail");

    let (ct, encoded) = encode_form_data(&src);

    // Test chunk sizes 1, 2, 3, 5, 7, 13, 37, and full-buffer (encoded.len()).
    for chunk_size in [1, 2, 3, 5, 7, 13, 37, encoded.len()] {
        let req = make_chunked_request(&ct, encoded.clone(), chunk_size, BodyLimit::default());
        let mut mp = req.multipart().await.expect("multipart ok");

        let mut fields = Vec::new();
        while let Some(field) = mp.next_field().await.expect("next_field ok") {
            let name = field.name().map(str::to_owned);
            let file_name = field.file_name().map(str::to_owned);
            let content_type = field.content_type().map(str::to_owned);
            let data = field.bytes().await.expect("bytes ok");
            fields.push((name, file_name, content_type, data.to_vec()));
        }

        assert_eq!(fields.len(), 4, "chunk_size={chunk_size}");
        assert_eq!(fields[0].0.as_deref(), Some("first"));
        assert_eq!(fields[0].1, None);
        assert_eq!(fields[0].3, b"hello\r\nworld");

        assert_eq!(fields[1].0.as_deref(), Some("bin"));
        assert_eq!(fields[1].1.as_deref(), Some("sample.bin"));
        assert_eq!(fields[1].2.as_deref(), Some("application/octet-stream"));
        assert_eq!(
            fields[1].3,
            b"prefix--partial-boundary\r\n--not-the-boundary\r\ndata"
        );

        assert_eq!(fields[2].0.as_deref(), Some("empty"));
        assert_eq!(fields[2].3, b"");

        assert_eq!(fields[3].0.as_deref(), Some("last"));
        assert_eq!(fields[3].3, b"tail");
    }
}

#[tokio::test]
async fn unread_field_draining_on_next_field_and_limit_enforcement() {
    let mut src = FormData::new();
    src.append_file(
        "skipped_file",
        "big.bin",
        "application/octet-stream",
        vec![b'x'; 2048],
    );
    src.append_text("kept", "after-skip");
    let (ct, encoded) = encode_form_data(&src);

    // Case 1: Skipping first field drains it cleanly and exposes second field.
    let req = make_chunked_request(&ct, encoded.clone(), 64, BodyLimit::default());
    let mut mp = req.multipart().await.expect("multipart ok");
    let first = mp.next_field().await.expect("first ok").expect("first");
    assert_eq!(first.name(), Some("skipped_file"));
    drop(first); // intentionally unread

    let second = mp.next_field().await.expect("second ok").expect("second");
    assert_eq!(second.name(), Some("kept"));
    assert_eq!(second.text().await.expect("text ok"), "after-skip");
    assert!(mp.next_field().await.expect("eof ok").is_none());

    // Case 2: Skipping a field that exceeds `max_file_bytes` still fails with 413 during drain.
    let req_limited = make_chunked_request(&ct, encoded, 64, BodyLimit::default());
    let limits = MultipartLimits::default().with_max_file_bytes(Some(512));
    let mut mp_limited = req_limited
        .multipart_with_limits(limits)
        .await
        .expect("multipart ok");
    let first_limited = mp_limited
        .next_field()
        .await
        .expect("first ok")
        .expect("first");
    assert_eq!(first_limited.name(), Some("skipped_file"));
    drop(first_limited);

    let err = match mp_limited.next_field().await {
        Err(err) => err,
        Ok(_) => panic!("expected 413 when draining oversized unread field"),
    };
    assert!(
        matches!(err, ServerError::Http(ref h) if h.status == 413),
        "expected 413 Payload Too Large, got {err:?}"
    );
}

#[tokio::test]
async fn enforces_all_multipart_limits_and_drops_upstream_stream_early() {
    // Helper to build a stream that records whether it was dropped before reaching the end.
    struct DropTracker {
        dropped: Arc<AtomicBool>,
        chunks_pulled: Arc<AtomicUsize>,
        remaining: std::vec::IntoIter<Bytes>,
    }
    impl Drop for DropTracker {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }
    impl futures_util::Stream for DropTracker {
        type Item = Result<Bytes, ServerError>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            match self.remaining.next() {
                Some(b) => {
                    self.chunks_pulled.fetch_add(1, Ordering::SeqCst);
                    std::task::Poll::Ready(Some(Ok(b)))
                }
                None => std::task::Poll::Ready(None),
            }
        }
    }

    // 1. max_parts
    {
        let mut fd = FormData::new();
        fd.append_text("a", "1");
        fd.append_text("b", "2");
        fd.append_text("c", "3");
        let (ct, encoded) = encode_form_data(&fd);
        let req = make_chunked_request(&ct, encoded, 32, BodyLimit::default());
        let mut mp = req
            .multipart_with_limits(MultipartLimits::default().with_max_parts(Some(2)))
            .await
            .unwrap();
        assert!(mp.next_field().await.unwrap().is_some());
        assert!(mp.next_field().await.unwrap().is_some());
        let err = mp.next_field().await.err().expect("3rd part must fail");
        assert!(matches!(err, ServerError::Http(ref h) if h.status == 413));
    }

    // 2. max_file_parts
    {
        let mut fd = FormData::new();
        fd.append_file("f1", "1.txt", "text/plain", b"a".to_vec());
        fd.append_file("f2", "2.txt", "text/plain", b"b".to_vec());
        let (ct, encoded) = encode_form_data(&fd);
        let req = make_chunked_request(&ct, encoded, 32, BodyLimit::default());
        let mut mp = req
            .multipart_with_limits(MultipartLimits::default().with_max_file_parts(Some(1)))
            .await
            .unwrap();
        assert!(mp.next_field().await.unwrap().is_some());
        let err = mp.next_field().await.err().expect("2nd file must fail");
        assert!(matches!(err, ServerError::Http(ref h) if h.status == 413));
    }

    // 3. max_text_fields
    {
        let mut fd = FormData::new();
        fd.append_text("t1", "a");
        fd.append_text("t2", "b");
        let (ct, encoded) = encode_form_data(&fd);
        let req = make_chunked_request(&ct, encoded, 32, BodyLimit::default());
        let mut mp = req
            .multipart_with_limits(MultipartLimits::default().with_max_text_fields(Some(1)))
            .await
            .unwrap();
        assert!(mp.next_field().await.unwrap().is_some());
        let err = mp
            .next_field()
            .await
            .err()
            .expect("2nd text field must fail");
        assert!(matches!(err, ServerError::Http(ref h) if h.status == 413));
    }

    // 4. max_header_bytes + early stream drop
    {
        let boundary = "hdr-limit-b";
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"x\"\r\nX-Big: {}\r\n\r\nhi\r\n--{boundary}--\r\n",
            "H".repeat(512)
        )
        .into_bytes();
        body.extend_from_slice(&vec![b'Z'; 4096]);
        let chunks: Vec<Bytes> = body.chunks(64).map(Bytes::copy_from_slice).collect();
        let total_chunks = chunks.len();
        let dropped = Arc::new(AtomicBool::new(false));
        let pulled = Arc::new(AtomicUsize::new(0));
        let tracker = DropTracker {
            dropped: Arc::clone(&dropped),
            chunks_pulled: Arc::clone(&pulled),
            remaining: chunks.into_iter(),
        };
        let mut headers = Headers::new();
        headers.set(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        );
        let req = Request::from_stream(
            "POST",
            "/up",
            headers,
            Box::pin(tracker),
            BodyLimit::default(),
        );
        let mut mp = req
            .multipart_with_limits(MultipartLimits::default().with_max_header_bytes(Some(128)))
            .await
            .unwrap();
        let err = mp
            .next_field()
            .await
            .err()
            .expect("oversized headers must fail");
        assert!(matches!(err, ServerError::Http(ref h) if h.status == 413));
        assert!(
            dropped.load(Ordering::SeqCst),
            "upstream stream must be dropped"
        );
        assert!(
            pulled.load(Ordering::SeqCst) < total_chunks,
            "must stop reading before exhausting upstream stream"
        );
    }

    // 5. max_text_field_bytes
    {
        let mut fd = FormData::new();
        fd.append_text("bio", "a".repeat(200));
        let (ct, encoded) = encode_form_data(&fd);
        let req = make_chunked_request(&ct, encoded, 32, BodyLimit::default());
        let mut mp = req
            .multipart_with_limits(MultipartLimits::default().with_max_text_field_bytes(Some(100)))
            .await
            .unwrap();
        let field = mp.next_field().await.unwrap().unwrap();
        let err = field.text().await.unwrap_err();
        assert!(matches!(err, ServerError::Http(ref h) if h.status == 413));
    }

    // 6. max_file_bytes + early stream drop
    {
        let mut fd = FormData::new();
        fd.append_file("f", "huge.bin", "application/octet-stream", vec![7u8; 4096]);
        let (ct, encoded) = encode_form_data(&fd);
        let chunks: Vec<Bytes> = encoded.chunks(128).map(Bytes::copy_from_slice).collect();
        let total_chunks = chunks.len();
        let dropped = Arc::new(AtomicBool::new(false));
        let pulled = Arc::new(AtomicUsize::new(0));
        let tracker = DropTracker {
            dropped: Arc::clone(&dropped),
            chunks_pulled: Arc::clone(&pulled),
            remaining: chunks.into_iter(),
        };
        let mut headers = Headers::new();
        headers.set("content-type", ct);
        let req = Request::from_stream(
            "POST",
            "/up",
            headers,
            Box::pin(tracker),
            BodyLimit::default(),
        );
        let mut mp = req
            .multipart_with_limits(MultipartLimits::default().with_max_file_bytes(Some(256)))
            .await
            .unwrap();
        let field = mp.next_field().await.unwrap().unwrap();
        let err = field.bytes().await.unwrap_err();
        assert!(matches!(err, ServerError::Http(ref h) if h.status == 413));
        assert!(
            dropped.load(Ordering::SeqCst),
            "upstream stream must be dropped"
        );
        assert!(
            pulled.load(Ordering::SeqCst) < total_chunks,
            "must stop reading before exhausting upstream stream"
        );
    }
}

#[tokio::test]
async fn content_disposition_case_insensitive_escaped_quotes_and_rfc5987_streaming() {
    let boundary = "cd-test-boundary";
    let body = format!(
        "--{boundary}\r\n\
         CONTENT-DISPOSITION: form-data; NAME=\"quote\\\"field\"; FILENAME=\"fallback.txt\"; FILENAME*=UTF-8''%E6%97%A5%E6%9C%AC%E8%AA%9E%20%22file%22.txt\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         X-Custom-Part: custom-value\r\n\
         \r\n\
         hello unicode\r\n\
         --{boundary}\r\n\
         Content-Disposition: form-data; name=\"escaped\"; filename=\"say \\\"hi\\\" \\\\ there;ok.txt\"\r\n\
         \r\n\
         payload\r\n\
         --{boundary}--\r\n"
    )
    .into_bytes();

    let req = make_chunked_request(
        &format!("multipart/form-data; BOUNDARY=\"{boundary}\""),
        body,
        17,
        BodyLimit::default(),
    );
    let mut mp = req.multipart().await.expect("multipart ok");

    let f1 = mp.next_field().await.unwrap().unwrap();
    assert_eq!(f1.name(), Some("quote\"field"));
    assert_eq!(f1.file_name(), Some("日本語 \"file\".txt"));
    assert_eq!(f1.content_type(), Some("text/plain; charset=utf-8"));
    assert_eq!(
        f1.headers().get("x-custom-part").as_deref(),
        Some("custom-value")
    );
    assert_eq!(f1.text().await.unwrap(), "hello unicode");

    let f2 = mp.next_field().await.unwrap().unwrap();
    assert_eq!(f2.name(), Some("escaped"));
    assert_eq!(f2.file_name(), Some(r#"say "hi" \ there;ok.txt"#));
    assert_eq!(f2.content_type(), None);
    assert_eq!(f2.text().await.unwrap(), "payload");

    assert!(mp.next_field().await.unwrap().is_none());
}

#[tokio::test]
async fn rejects_malformed_multipart_requests_with_400() {
    // Missing boundary
    let mut h = Headers::new();
    h.set("content-type", "multipart/form-data");
    let req = Request::new("POST", "/up", h, Some(Vec::new()), BodyLimit::default());
    let err = req.multipart().await.err().expect("missing boundary");
    assert!(matches!(err, ServerError::Http(ref e) if e.status == 400));

    // Non-multipart Content-Type
    let mut h2 = Headers::new();
    h2.set("content-type", "application/json");
    let req2 = Request::new(
        "POST",
        "/up",
        h2,
        Some(b"{}".to_vec()),
        BodyLimit::default(),
    );
    let err2 = req2.multipart().await.err().expect("non-multipart");
    assert!(matches!(err2, ServerError::Http(ref e) if e.status == 400));

    // Truncated body (missing closing boundary)
    let req3 = make_chunked_request(
        "multipart/form-data; boundary=abc",
        b"--abc\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nunterminated".to_vec(),
        8,
        BodyLimit::default(),
    );
    let mut mp3 = req3.multipart().await.unwrap();
    let f3 = mp3.next_field().await.unwrap().unwrap();
    let err3 = f3.bytes().await.unwrap_err();
    assert!(matches!(err3, ServerError::Http(ref e) if e.status == 400));

    // Invalid UTF-8 in field.text()
    let req4 = make_chunked_request(
        "multipart/form-data; boundary=abc",
        b"--abc\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\n\xff\xfe\r\n--abc--\r\n"
            .to_vec(),
        16,
        BodyLimit::default(),
    );
    let mut mp4 = req4.multipart().await.unwrap();
    let f4 = mp4.next_field().await.unwrap().unwrap();
    let err4 = f4.text().await.unwrap_err();
    assert!(matches!(err4, ServerError::Http(ref e) if e.status == 400));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn server_route_preserves_default_body_limit_and_allows_route_override_for_streaming_multipart()
 {
    use cordis_core::Context;
    use cordis_server::{
        DEFAULT_BODY_LIMIT, HttpResponseData, InjectRequest, RouteOptions, Server, ServerConfig,
    };

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    // Default route uses DEFAULT_BODY_LIMIT (1 MiB).
    server
        .post(
            &ctx,
            "/default-upload",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let mut mp = req.multipart().await?;
                    let mut total = 0usize;
                    while let Some(mut field) = mp.next_field().await? {
                        while let Some(chunk) = field.chunk().await? {
                            total += chunk.len();
                        }
                    }
                    Ok(Some(HttpResponseData::text(200, total.to_string())))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Large upload route overrides BodyLimit to 4 MiB.
    server
        .post(
            &ctx,
            "/large-upload",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let limits =
                        MultipartLimits::default().with_max_file_bytes(Some(3 * 1024 * 1024));
                    let mut mp = req.multipart_with_limits(limits).await?;
                    let mut summary = String::new();
                    while let Some(mut field) = mp.next_field().await? {
                        let name = field.name().unwrap_or_default().to_owned();
                        let mut total = 0usize;
                        while let Some(chunk) = field.chunk().await? {
                            total += chunk.len();
                        }
                        summary.push_str(&format!("{name}={total};"));
                    }
                    Ok(Some(HttpResponseData::text(200, summary)))
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(4 * 1024 * 1024)),
        )
        .unwrap();

    // Build a 1.5 MiB multipart payload (exceeds DEFAULT_BODY_LIMIT).
    let file_size = DEFAULT_BODY_LIMIT + 512 * 1024;
    let mut fd = FormData::new();
    fd.append_file(
        "blob",
        "big.bin",
        "application/octet-stream",
        vec![0xAB; file_size],
    );
    let (ct, encoded) = encode_form_data(&fd);

    // Default route must reject with 413 Payload Too Large.
    let res_default = server
        .inject(
            InjectRequest::post("/default-upload")
                .header("content-type", &ct)
                .body(encoded.clone()),
        )
        .await;
    assert_eq!(res_default.status(), 413);

    // Route with overridden BodyLimit must accept and stream all bytes.
    let res_large = server
        .inject(
            InjectRequest::post("/large-upload")
                .header("content-type", &ct)
                .body(encoded),
        )
        .await;
    assert_eq!(res_large.status(), 200);
    assert_eq!(res_large.text(), format!("blob={file_size};"));
}

#[tokio::test]
async fn request_form_data_handles_malformed_empty_multipart_part_without_panicking() {
    use cordis_server::multipart::FormEntry;

    let mut headers = Headers::new();
    headers.set("content-type", "multipart/form-data; boundary=b");
    let payload = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--b--\r\n".to_vec();
    let req = Request::new(
        "POST",
        "/upload",
        headers,
        Some(payload),
        BodyLimit::default(),
    );

    let form = req
        .form_data()
        .await
        .expect("Request::form_data should succeed on malformed empty part");
    assert_eq!(form.entries().len(), 1);
    assert_eq!(form.get("a"), Some(&FormEntry::Text(String::new())));
}
