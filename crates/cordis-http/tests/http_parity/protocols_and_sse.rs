use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use cordis_core::{Context, EventOptions};
use cordis_fs::Fs;
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_http::{
    DecodedValue, HeaderPatch, Http, HttpConfig, HttpError, HttpErrorCode, HttpErrorMeta,
    HttpFetchEvent, HttpResponse, NtexHttpTransport, ProxyDescriptor, RequestBody, RequestConfig,
    ResponseType, RetryConfig, ServerSentEvent, SocksDnsMode, SocksProxyDescriptor, SocksVersion,
    from_postcard_bytes, parse_event_stream, to_postcard_bytes, validate_http_config,
    validate_raw_config_json,
};
use futures_util::stream::{self, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::harness::spawn_http_server;

#[tokio::test]
async fn data_url_and_file_url_protocols_via_cordis_fs() {
    let ctx = Context::new();
    let fs = Arc::new(Fs::new());
    let mem = Arc::new(MemoryFs::new());
    mem.populate(
        "file:///",
        &BTreeMap::from([("hello.txt".to_string(), MemoryTree::text("from-memory-fs"))]),
    )
    .unwrap();
    let _mount = fs.mount("file:", mem).unwrap();

    let transport = Arc::new(NtexHttpTransport::new());
    let http = Http::register_with(&ctx, HttpConfig::default(), fs, transport).unwrap();

    // data: base64
    let b64 = http
        .get(
            "data:text/plain;base64,SGVsbG8gV29ybGQ=",
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(b64, "Hello World");

    // data: percent-encoded
    let pct = http
        .get(
            "data:text/plain,hello%20cordis%21",
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(pct, "hello cordis!");

    // data: non-GET returns 405
    let err_405 = http
        .post(
            "data:text/plain,hi",
            RequestBody::empty(),
            RequestConfig::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_405.status(), Some(405));

    // file: via cordis-fs MemoryFs
    let file_text = http
        .get("file:///hello.txt", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(file_text, "from-memory-fs");

    // file: missing -> 404
    let err_404 = http
        .get("file:///does-not-exist.txt", RequestConfig::default())
        .await
        .unwrap_err();
    assert_eq!(err_404.status(), Some(404));

    // file: non-GET -> 405
    let file_405 = http
        .post(
            "file:///hello.txt",
            RequestBody::empty(),
            RequestConfig::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(file_405.status(), Some(405));
}

#[tokio::test]
async fn custom_decoder_and_http_fetch_interceptor() {
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Register custom http/fetch handler
    let _fetch_guard = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
            |_payload, _next| {
                Box::pin(async move {
                    Ok(Ok(HttpResponse::new(200, "OK", b"21".as_slice())
                        .with_header("content-type", "text/plain")))
                })
            },
            EventOptions::prepend(),
        )
        .unwrap();

    // Register custom decoder
    let decoder_guard = http
        .decoder("double", |resp| {
            Box::pin(async move {
                let text = resp.text().await?;
                let n: i64 = text.trim().parse().unwrap_or(0);
                DecodedValue::from_json(&(n * 2))
            })
        })
        .unwrap();

    let val: i64 = http
        .get(
            "http://intercepted.local/num",
            RequestConfig::default().response_type(ResponseType::Custom("double".into())),
        )
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(val, 42);

    // Disposing decoder removes it
    decoder_guard.dispose().await.unwrap();
    let missing_err = http
        .get(
            "http://intercepted.local/num",
            RequestConfig::default().response_type(ResponseType::Custom("double".into())),
        )
        .await
        .unwrap_err();
    assert!(missing_err.to_string().contains("Unknown responseType"));
}

#[tokio::test]
async fn whatwg_event_stream_parser_and_live_sse() {
    // Chunked stream with UTF-8 BOM, CRLF/CR/LF split across chunks, comments, id, retry, multi-line data
    let chunks: Vec<Result<Bytes, HttpError>> = vec![
        Ok(Bytes::from_static(b"\xEF\xBB\xBF: a comment\r")),
        Ok(Bytes::from_static(b"\nevent: update\r")),
        Ok(Bytes::from_static(b"id: 42\nretry: 1500\n")),
        Ok(Bytes::from_static(b"data: line 1\r\ndata: line 2\n\n")),
        Ok(Bytes::from_static(b"id: bad\0id\ndata: second\r\r")),
        Ok(Bytes::from_static(b"data: trailing-no-blank-line")),
    ];
    let mut sse = parse_event_stream(stream::iter(chunks));
    let mut events = Vec::new();
    while let Some(item) = sse.next().await {
        events.push(item.unwrap());
    }

    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event, "update");
    assert_eq!(events[0].data, "line 1\nline 2");
    assert_eq!(events[0].id, "42");
    assert_eq!(events[0].retry, Some(1500));

    // id containing NUL is ignored so lastEventId persists as "42"
    assert_eq!(events[1].event, "message");
    assert_eq!(events[1].data, "second");
    assert_eq!(events[1].id, "42");
    assert_eq!(events[1].retry, None);

    // Live HTTP SSE endpoint
    let (base, server) = spawn_http_server(|_, _, _, _| async move {
        let payload = b"event: ping\nid: 1\ndata: pong\n\n".to_vec();
        (
            200,
            vec![("Content-Type".into(), "text/event-stream".into())],
            payload,
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let events_url = format!("{base}/events");
    let mut live_sse = http
        .get(
            &events_url,
            RequestConfig::default().response_type(ResponseType::EventStream),
        )
        .await
        .unwrap()
        .into_event_stream()
        .unwrap();
    let first = live_sse.next().await.unwrap().unwrap();
    assert_eq!(first.event, "ping");
    assert_eq!(first.id, "1");
    assert_eq!(first.data, "pong");

    server.abort();
}

#[test]
fn config_validation_and_postcard_round_trips() {
    // Config validation
    let valid_cfg = HttpConfig {
        base_url: Some("https://api.example.com".into()),
        timeout: Some(3000),
        proxy_agent: Some("http://127.0.0.1:8080".into()),
        no_proxy: Some(vec!["localhost".into(), ".internal".into()]),
        keep_alive: Some(true),
        retry: Some(RetryConfig {
            max_retries: Some(2),
            delay: Some(100),
            backoff_factor: Some(2.0),
            max_delay: Some(1000),
            jitter: Some(true),
            status_codes: Some(vec![429, 503]),
            methods: Some(vec!["GET".into(), "HEAD".into()]),
        }),
        headers: HeaderPatch::new().set("x-token", "abc").omit("x-drop"),
        ..HttpConfig::default()
    };
    validate_http_config(&valid_cfg).unwrap();

    // Invalid raw ConfigValue configs
    use cordis_config_core::ConfigValue;
    let err = validate_raw_config_json(
        &ConfigValue::object(vec![("timeout".into(), ConfigValue::Int(-1))]),
        true,
    )
    .unwrap_err();
    assert_eq!(err.field, "timeout");

    let err = validate_raw_config_json(
        &ConfigValue::object(vec![("timeout".into(), ConfigValue::String("fast".into()))]),
        true,
    )
    .unwrap_err();
    assert_eq!(err.field, "timeout");

    let err = validate_raw_config_json(
        &ConfigValue::object(vec![(
            "noProxy".into(),
            ConfigValue::Array(vec![ConfigValue::Int(123)]),
        )]),
        true,
    )
    .unwrap_err();
    assert_eq!(err.field, "noProxy[0]");

    let err = validate_raw_config_json(
        &ConfigValue::object(vec![(
            "retry".into(),
            ConfigValue::object(vec![("backoffFactor".into(), ConfigValue::Float(0.5))]),
        )]),
        true,
    )
    .unwrap_err();
    assert_eq!(err.field, "retry.backoffFactor");

    let err = validate_raw_config_json(
        &ConfigValue::object(vec![(
            "headers".into(),
            ConfigValue::object(vec![("x-count".into(), ConfigValue::Int(1))]),
        )]),
        true,
    )
    .unwrap_err();
    assert_eq!(err.field, "headers.x-count");

    // Valid raw ConfigValue config (and allow_base_url = false ignores baseUrl)
    let raw_valid = ConfigValue::object(vec![
        (
            "baseUrl".into(),
            ConfigValue::String("https://api.example.com".into()),
        ),
        (
            "headers".into(),
            ConfigValue::object(vec![("x-token".into(), ConfigValue::String("abc".into()))]),
        ),
        ("timeout".into(), ConfigValue::Int(3000)),
        ("keepAlive".into(), ConfigValue::Bool(true)),
        (
            "noProxy".into(),
            ConfigValue::Array(vec![ConfigValue::String("localhost".into())]),
        ),
        (
            "retry".into(),
            ConfigValue::object(vec![
                ("maxRetries".into(), ConfigValue::Int(2)),
                ("delay".into(), ConfigValue::Int(100)),
                ("maxDelay".into(), ConfigValue::Int(1000)),
                ("backoffFactor".into(), ConfigValue::Float(2.0)),
                (
                    "methods".into(),
                    ConfigValue::Array(vec![ConfigValue::String("GET".into())]),
                ),
                (
                    "statusCodes".into(),
                    ConfigValue::Array(vec![ConfigValue::Int(429), ConfigValue::Int(503)]),
                ),
            ]),
        ),
    ]);
    let parsed_with_base = validate_raw_config_json(&raw_valid, true).unwrap();
    assert_eq!(
        parsed_with_base.base_url.as_deref(),
        Some("https://api.example.com")
    );
    assert_eq!(parsed_with_base.timeout, Some(3000));
    assert_eq!(
        parsed_with_base
            .retry
            .as_ref()
            .and_then(|r| r.backoff_factor),
        Some(2.0)
    );
    let parsed_without_base = validate_raw_config_json(&raw_valid, false).unwrap();
    assert_eq!(parsed_without_base.base_url, None);

    // Postcard binary round-trip: HttpConfig
    let cfg_bytes = to_postcard_bytes(&valid_cfg).unwrap();
    let cfg_back: HttpConfig = from_postcard_bytes(&cfg_bytes).unwrap();
    assert_eq!(cfg_back, valid_cfg);

    // Postcard binary round-trip: ProxyDescriptor (HTTP and SOCKS)
    let http_proxy = ProxyDescriptor::Http {
        url: "http://user:pass@127.0.0.1:8080".into(),
    };
    let hp_bytes = to_postcard_bytes(&http_proxy).unwrap();
    let hp_back: ProxyDescriptor = from_postcard_bytes(&hp_bytes).unwrap();
    assert_eq!(hp_back, http_proxy);

    let socks_proxy = ProxyDescriptor::Socks(SocksProxyDescriptor {
        version: SocksVersion::V5,
        host: "127.0.0.1".into(),
        port: 1080,
        dns: SocksDnsMode::Remote,
        username: Some("alice".into()),
        password: Some("s3cr3t".into()),
        timeout: Some(5000),
    });
    let sp_bytes = to_postcard_bytes(&socks_proxy).unwrap();
    let sp_back: ProxyDescriptor = from_postcard_bytes(&sp_bytes).unwrap();
    assert_eq!(sp_back, socks_proxy);

    // Postcard binary round-trip: HttpErrorMeta
    let err_meta = HttpErrorMeta {
        code: Some(HttpErrorCode::StatusError),
        message: "GET https://api.example.com/v1 failed with status 503".into(),
        method: Some("GET".into()),
        url: Some("https://api.example.com/v1".into()),
        status: Some(503),
        timeout: None,
        cause: Some("upstream overloaded".into()),
    };
    let em_bytes = to_postcard_bytes(&err_meta).unwrap();
    let em_back: HttpErrorMeta = from_postcard_bytes(&em_bytes).unwrap();
    assert_eq!(em_back, err_meta);

    // Postcard binary round-trip: ServerSentEvent
    let sse = ServerSentEvent {
        event: "message".into(),
        data: "hello".into(),
        id: "7".into(),
        retry: Some(3000),
    };
    let sse_bytes = to_postcard_bytes(&sse).unwrap();
    let sse_back: ServerSentEvent = from_postcard_bytes(&sse_bytes).unwrap();
    assert_eq!(sse_back, sse);
}

#[test]
fn request_body_encode_buffered_rejects_stream() {
    let stream_body = RequestBody::stream(stream::iter([Ok(Bytes::from_static(b"hello"))]));
    let err = stream_body.encode_buffered().unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("stream"),
        "expected stream error message, got: {err}"
    );
}

#[tokio::test]
async fn direct_streaming_upload_delivers_first_chunk_before_stream_ends() {
    let (first_chunk_seen_tx, first_chunk_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let first_chunk_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_chunk_seen_tx)));
    let received_body = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let body_srv = Arc::clone(&received_body);
    let gate_srv = Arc::clone(&first_chunk_seen_tx);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = sock.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        buf.drain(..header_end + 4);

        let mut decoded = Vec::new();
        loop {
            while !buf.windows(2).any(|w| w == b"\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF before chunk size");
                buf.extend_from_slice(&tmp[..n]);
            }
            let line_end = buf.windows(2).position(|w| w == b"\r\n").unwrap();
            let size_hex = String::from_utf8_lossy(&buf[..line_end]).trim().to_string();
            buf.drain(..line_end + 2);
            let chunk_len = usize::from_str_radix(&size_hex, 16).unwrap();
            if chunk_len == 0 {
                while !buf.windows(2).any(|w| w == b"\r\n") {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                break;
            }
            while buf.len() < chunk_len + 2 {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF in chunk data");
                buf.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&buf[..chunk_len]);
            buf.drain(..chunk_len + 2);

            if let Some(tx) = gate_srv.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }

        *body_srv.lock().unwrap() = decoded.clone();
        let resp_body = format!("direct:{}", decoded.len());
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, HttpError>>(4);
    tokio::spawn(async move {
        tx.send(Ok(Bytes::from_static(b"first-direct-")))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), first_chunk_seen_rx)
            .await
            .expect("direct server must receive first chunk before stream finishes")
            .unwrap();
        tx.send(Ok(Bytes::from_static(b"second-direct")))
            .await
            .unwrap();
    });
    let body_stream = stream::unfold(
        rx,
        |mut r| async move { r.recv().await.map(|item| (item, r)) },
    );

    let res = http
        .post(
            &format!("http://127.0.0.1:{port}/stream-upload"),
            RequestBody::stream(body_stream),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(res, "direct:26");
    assert_eq!(
        *received_body.lock().unwrap(),
        b"first-direct-second-direct"
    );

    server.abort();
}

#[tokio::test]
async fn file_url_streams_incrementally_without_buffering_whole_file() {
    use cordis_fs::{BoxFuture, Capabilities, FsProvider, ReadOptions, ReadResult, SupportedOps};

    struct GatedStreamFs {
        release_second: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    }

    impl FsProvider for GatedStreamFs {
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                read: true,
                ..SupportedOps::default()
            }
        }

        fn read(
            &self,
            _url: url::Url,
            _options: ReadOptions,
        ) -> BoxFuture<'_, cordis_fs::FsResult<ReadResult>> {
            let gate = Arc::clone(&self.release_second);
            Box::pin(async move {
                let rx = gate.lock().await.take();
                let (tx, ch_rx) = tokio::sync::mpsc::channel::<cordis_fs::FsResult<Vec<u8>>>(2);
                tokio::spawn(async move {
                    let _ = tx.send(Ok(b"file-chunk-1-".to_vec())).await;
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    let _ = tx.send(Ok(b"file-chunk-2".to_vec())).await;
                });
                let byte_stream = Box::pin(stream::unfold(ch_rx, |mut r| async move {
                    r.recv().await.map(|item| (item, r))
                }));
                Ok(ReadResult {
                    stream: byte_stream,
                    version: None,
                })
            })
        }
    }

    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let fs = Arc::new(Fs::new());
    let provider = Arc::new(GatedStreamFs {
        release_second: Arc::new(tokio::sync::Mutex::new(Some(release_rx))),
    });
    let _mount = fs.mount("file:", provider).unwrap();

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::new());
    let http = Http::register_with(&ctx, HttpConfig::default(), fs, transport).unwrap();

    // `request()` must return 200 OK and yield chunk 1 BEFORE chunk 2 is released.
    let resp = tokio::time::timeout(
        Duration::from_secs(3),
        http.request("file:///streamed.txt", RequestConfig::default()),
    )
    .await
    .expect("file: URL response must resolve before whole file is read")
    .unwrap();
    assert_eq!(resp.status, 200);

    let mut body = resp.stream();
    let c1 = tokio::time::timeout(Duration::from_secs(3), body.next())
        .await
        .expect("first file chunk must arrive before second chunk is released")
        .unwrap()
        .unwrap();
    assert_eq!(&c1[..], b"file-chunk-1-");

    let _ = release_tx.send(());

    let c2 = tokio::time::timeout(Duration::from_secs(3), body.next())
        .await
        .expect("second file chunk must arrive after release")
        .unwrap()
        .unwrap();
    assert_eq!(&c2[..], b"file-chunk-2");
    assert!(body.next().await.is_none());
}
