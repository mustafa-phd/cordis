#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cordis_core::{Context, EffectOutput, EventOptions, Service};
use cordis_fs::Fs;
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_http::{
    AbortController, DecodedValue, HeaderPatch, Http, HttpConfig, HttpError, HttpErrorCode,
    HttpErrorMeta, HttpFetchEvent, HttpResponse, HttpTransport, NtexHttpTransport, ProxyDescriptor,
    RedirectMode, RequestBody, RequestConfig, ResponseType, RetryConfig, ServerSentEvent,
    SocksDnsMode, SocksProxyDescriptor, SocksVersion, WsMessage, compute_backoff_delay,
    from_postcard_bytes, merge_headers, parse_event_stream, parse_retry_after,
    parse_retry_after_at, resolve_retry_policy, resolve_url, sanitize_url, to_postcard_bytes,
    validate_http_config, validate_raw_config_json,
};
use futures_util::stream::{self, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Spawns a lightweight local HTTP/1.1 test server that accepts multiple connections
/// and delegates parsed `(method, path, headers, body)` to `handler`.
async fn spawn_http_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(String, String, BTreeMap<String, String>, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = (u16, Vec<(String, String)>, Vec<u8>)> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = header_text.split("\r\n");
                let request_line = lines.next().unwrap_or("");
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let content_length: usize = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = buf[(header_end + 4)..].to_vec();
                while body.len() < content_length {
                    match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&tmp[..n]),
                    }
                }
                body.truncate(content_length);

                let (status, resp_headers, resp_body) = handler(method, path, headers, body).await;
                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    204 => "No Content",
                    302 => "Found",
                    400 => "Bad Request",
                    404 => "Not Found",
                    429 => "Too Many Requests",
                    500 => "Internal Server Error",
                    503 => "Service Unavailable",
                    _ => "OK",
                };
                let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
                let mut has_cl = false;
                for (k, v) in &resp_headers {
                    if k.eq_ignore_ascii_case("content-length") {
                        has_cl = true;
                    }
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                if !has_cl {
                    out.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
                }
                out.push_str("Connection: close\r\n\r\n");
                let _ = socket.write_all(out.as_bytes()).await;
                let _ = socket.write_all(&resp_body).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), task)
}

#[tokio::test]
async fn basic_get_post_put_patch_delete_head_and_auto_json() {
    let (base, server) = spawn_http_server(|method, path, headers, body| async move {
        let payload = serde_json::json!({
            "method": method,
            "path": path,
            "contentType": headers.get("content-type"),
            "customHeader": headers.get("x-test"),
            "body": String::from_utf8_lossy(&body),
        });
        if method == "HEAD" {
            return (
                200,
                vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("X-Head-Marker".into(), "present".into()),
                ],
                Vec::new(),
            );
        }
        if path == "/text" {
            return (
                200,
                vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                b"hello world".to_vec(),
            );
        }
        if path == "/vnd-json" {
            return (
                200,
                vec![("Content-Type".into(), "application/vnd.api+json".into())],
                br#"{"ok":true}"#.to_vec(),
            );
        }
        (
            200,
            vec![(
                "Content-Type".into(),
                "application/json; charset=utf-8".into(),
            )],
            serde_json::to_vec(&payload).unwrap(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base.clone()),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // GET text
    let text = http
        .get("/text", RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(text, "hello world");

    // GET auto JSON with charset
    let json: serde_json::Value = http
        .get("/echo", RequestConfig::default().header("X-Test", "abc"))
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(json["method"], "GET");
    assert_eq!(json["path"], "/echo");
    assert_eq!(json["customHeader"], "abc");

    // GET +json suffix
    let vnd: serde_json::Value = http
        .get("/vnd-json", RequestConfig::default())
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(vnd["ok"], true);

    // POST JSON
    let posted: serde_json::Value = http
        .post(
            "/items",
            RequestBody::json(&serde_json::json!({"a": 1})).unwrap(),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(posted["method"], "POST");
    assert_eq!(posted["contentType"], "application/json");
    assert_eq!(posted["body"], r#"{"a":1}"#);

    // POST form-urlencoded
    let form: serde_json::Value = http
        .post(
            "/form",
            RequestBody::Bytes {
                data: Bytes::from_static(b"foo=bar+baz&n=42"),
                content_type: Some("application/x-www-form-urlencoded".into()),
            },
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(form["contentType"], "application/x-www-form-urlencoded");
    assert_eq!(form["body"], "foo=bar+baz&n=42");

    // PUT / PATCH / DELETE
    let put: serde_json::Value = http
        .put("/r", RequestBody::text("up"), RequestConfig::default())
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(put["method"], "PUT");
    assert_eq!(put["body"], "up");

    let patch: serde_json::Value = http
        .patch(
            "/r",
            RequestBody::bytes(b"bin".as_slice()),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(patch["method"], "PATCH");
    assert_eq!(patch["body"], "bin");

    let del: serde_json::Value = http
        .delete("/r", RequestConfig::default())
        .await
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(del["method"], "DELETE");

    // HEAD returns headers
    let head_headers = http
        .head("/h", RequestConfig::default())
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(head_headers.get("x-head-marker"), Some("present"));

    server.abort();
}

#[tokio::test]
async fn config_merging_headers_omission_extend_and_intercept() {
    // Case-insensitive header merging with nullable removal
    let base_headers = HeaderPatch::new()
        .set("Authorization", "Bearer a")
        .set("X-Keep", "1");

    let override_headers = HeaderPatch::new()
        .omit("authorization")
        .set("x-keep", "2")
        .set("X-New", "3");

    let merged = merge_headers([&base_headers, &override_headers]);
    assert_eq!(merged.get("authorization"), None);
    assert_eq!(merged.get("x-keep"), Some("2"));
    assert_eq!(merged.get("x-new"), Some("3"));

    // URL resolution with base_url and params
    let params = vec![
        ("b".to_string(), Some("2".to_string())),
        ("c".to_string(), Some("hello world".to_string())),
    ];
    let resolved = resolve_url(
        "/api/v1/items?a=1",
        Some("https://example.com/root/"),
        &params,
        false,
    )
    .unwrap();
    assert_eq!(
        resolved.as_str(),
        "https://example.com/api/v1/items?a=1&b=2&c=hello+world"
    );

    // Absolute URL overrides base_url
    let abs = resolve_url(
        "https://other.test/path",
        Some("https://example.com/root/"),
        &[],
        false,
    )
    .unwrap();
    assert_eq!(abs.as_str(), "https://other.test/path");

    // Service extend + intercept merging
    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some("https://base.example".into()),
            timeout: Some(5000),
            headers: base_headers.clone(),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let child = http.extend(HttpConfig {
        timeout: Some(2500),
        headers: override_headers.clone(),
        ..HttpConfig::default()
    });
    let effective = child.resolve_config(None);
    assert_eq!(effective.base_url.as_deref(), Some("https://base.example"));
    assert_eq!(effective.timeout, Some(2500));

    let intercepted = http.merge_intercept(&[
        HttpConfig {
            timeout: Some(1500),
            ..HttpConfig::default()
        },
        HttpConfig {
            base_url: Some("https://override.example".into()),
            ..HttpConfig::default()
        },
    ]);
    assert_eq!(
        intercepted.base_url.as_deref(),
        Some("https://override.example")
    );
    assert_eq!(intercepted.timeout, Some(1500));
}

#[tokio::test]
async fn status_error_validate_status_and_sanitize_url() {
    let (base, server) = spawn_http_server(|_, path, _, _| async move {
        if path == "/404" {
            return (
                404,
                vec![("Content-Type".into(), "text/plain".into())],
                b"not found".to_vec(),
            );
        }
        (500, vec![], b"boom".to_vec())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Non-2xx returns HttpError::StatusError with sanitized URL (credentials stripped)
    let url_with_creds = base.replace("http://", "http://alice:supersecret@") + "/500";
    let err = http
        .get(&url_with_creds, RequestConfig::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err.status(), Some(500));
    let meta = err.meta();
    let meta_url = meta.url.as_deref().unwrap_or("");
    assert!(!meta_url.contains("alice"));
    assert!(!meta_url.contains("supersecret"));
    assert!(!err.to_string().contains("supersecret"));

    // Custom validate_status allows 404
    let url_404 = format!("{base}/404");
    let resp = http
        .get(
            &url_404,
            RequestConfig::default().validate_status(|s| s == 404),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(resp, "not found");

    // sanitize_url standalone
    assert_eq!(
        sanitize_url("https://user:pass@example.com:8443/a?b=1"),
        "https://example.com:8443/a?b=1"
    );

    server.abort();
}

#[tokio::test]
async fn timeout_and_abort_signal() {
    let (base, server) = spawn_http_server(|_, _, _, _| async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        (200, vec![], b"late".to_vec())
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Timeout
    let url_with_creds = base.replace("http://", "http://u:p@") + "/slow";
    let err = http
        .get(&url_with_creds, RequestConfig::default().timeout(100))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert!(!err.meta().url.as_deref().unwrap_or("").contains("u:p"));

    // Pre-aborted signal
    let controller = AbortController::new();
    controller.abort("cancelled early");
    let slow_url = format!("{base}/slow");
    let err = http
        .get(
            &slow_url,
            RequestConfig::default().signal(controller.signal()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Aborted));

    // Mid-flight abort
    let controller2 = AbortController::new();
    let signal2 = controller2.signal();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        controller2.abort("mid-flight");
    });
    let err2 = http
        .get(&slow_url, RequestConfig::default().signal(signal2))
        .await
        .unwrap_err();
    assert_eq!(err2.code(), Some(HttpErrorCode::Aborted));

    server.abort();
}

#[tokio::test]
async fn redirect_follow_manual_and_error() {
    let (base, server) = spawn_http_server(|_, path, _, _| async move {
        if path == "/start" {
            return (302, vec![("Location".into(), "/dest".into())], Vec::new());
        }
        (
            200,
            vec![("Content-Type".into(), "text/plain".into())],
            b"arrived".to_vec(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let start_url = format!("{base}/start");

    // Follow (default)
    let text = http
        .get(&start_url, RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(text, "arrived");

    // Manual
    let mut manual_cfg = RequestConfig::default().validate_status(|s| s == 302);
    manual_cfg.redirect = RedirectMode::Manual;
    let resp = http.request(&start_url, manual_cfg).await.unwrap();
    assert_eq!(resp.status, 302);
    assert_eq!(resp.headers.get("location"), Some("/dest"));

    // Error
    let err_cfg = RequestConfig {
        redirect: RedirectMode::Error,
        ..RequestConfig::default()
    };
    let err = http.get(&start_url, err_cfg).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));

    server.abort();
}

#[tokio::test]
async fn retry_policy_backoff_retry_after_and_live_retries() {
    // Unit checks on retry helpers
    let policy = resolve_retry_policy(
        Some(&RetryConfig {
            max_retries: Some(3),
            delay: Some(100),
            backoff_factor: Some(2.0),
            max_delay: Some(500),
            jitter: Some(false),
            status_codes: None,
            methods: None,
        }),
        "GET",
        false,
    );
    assert_eq!(policy.max_retries, 3);
    assert_eq!(compute_backoff_delay(0, &policy, None), 100);
    assert_eq!(compute_backoff_delay(1, &policy, None), 200);
    assert_eq!(compute_backoff_delay(2, &policy, None), 400);
    assert_eq!(compute_backoff_delay(3, &policy, None), 500);

    // parse_retry_after delta-seconds and HTTP-date
    assert_eq!(parse_retry_after(Some("12")), Some(12_000));
    assert_eq!(parse_retry_after(Some("0")), Some(0));
    assert_eq!(parse_retry_after(Some("-5")), None);
    let now_ms = 1_700_000_000_000u64; // Tue, 14 Nov 2023 22:13:20 GMT
    let target = "Tue, 14 Nov 2023 22:13:25 GMT";
    assert_eq!(parse_retry_after_at(Some(target), now_ms), Some(5_000));

    // Live server: fails twice with 503 + Retry-After: 0, succeeds on 3rd attempt
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let (base, server) = spawn_http_server(move |method, path, _, _| {
        let attempts_srv = Arc::clone(&attempts_srv);
        async move {
            let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
            if path == "/flaky" && n < 3 {
                return (
                    503,
                    vec![("Retry-After".into(), "0".into())],
                    format!("fail {n}").into_bytes(),
                );
            }
            if path == "/post-fail" {
                return (503, vec![], b"unavailable".to_vec());
            }
            (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                format!("ok:{method}:{n}").into_bytes(),
            )
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            retry: Some(RetryConfig {
                max_retries: Some(3),
                delay: Some(10),
                backoff_factor: Some(1.0),
                max_delay: Some(50),
                jitter: None,
                status_codes: None,
                methods: None,
            }),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // GET retries and succeeds on 3rd try
    let flaky_url = format!("{base}/flaky");
    let body = http
        .get(&flaky_url, RequestConfig::default())
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert_eq!(body, "ok:GET:3");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // POST does not retry by default
    attempts.store(0, Ordering::SeqCst);
    let post_url = format!("{base}/post-fail");
    let post_err = http
        .post(&post_url, RequestBody::text("x"), RequestConfig::default())
        .await
        .unwrap_err();
    assert_eq!(post_err.status(), Some(503));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    server.abort();
}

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

#[tokio::test]
async fn live_websocket_and_fiber_disposal_closes_with_1000() {
    struct WsEchoService {
        closed_tx: Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Option<u16>>>>>,
    }

    impl ntex::Service<ntex::web::ws::WsSink, ntex::ws::Frame> for WsEchoService {
        type Res = Option<ntex::ws::Message>;
        type Error = std::io::Error;

        async fn call(
            &self,
            frame: ntex::ws::Frame,
            _ctx: ntex::service::Ctx<'_, Self, ntex::web::ws::WsSink>,
        ) -> Result<Self::Res, Self::Error> {
            match frame {
                ntex::ws::Frame::Text(bytes) => {
                    let s = String::from_utf8_lossy(&bytes).into_owned();
                    Ok(Some(ntex::ws::Message::Text(format!("echo:{s}").into())))
                }
                ntex::ws::Frame::Binary(bytes) => Ok(Some(ntex::ws::Message::Binary(bytes))),
                ntex::ws::Frame::Close(reason) => {
                    let code = reason.as_ref().map(|r| u16::from(r.code));
                    if let Some(tx) = self.closed_tx.lock().unwrap().take() {
                        let _ = tx.send(code);
                    }
                    Ok(Some(ntex::ws::Message::Close(reason)))
                }
                _ => Ok(None),
            }
        }
    }

    // Spawn a minimal ntex WebSocket echo server on a dedicated ntex::rt::System thread
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel::<u16>();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<Option<u16>>();
    let closed_tx = Arc::new(std::sync::Mutex::new(Some(closed_tx)));

    std::thread::spawn(move || {
        let sys = ntex::rt::System::new("test-ws-srv", ntex::rt::DefaultRuntime);
        sys.block_on(async move {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let _ = addr_tx.send(port);

            let server = ntex::web::HttpServer::new(async move |_| {
                let closed_tx = Arc::clone(&closed_tx);
                ntex::web::App::new().route(
                    "/ws",
                    ntex::web::get().to(move |req: ntex::web::HttpRequest| {
                        let closed_tx = Arc::clone(&closed_tx);
                        async move {
                            ntex::web::ws::start(&req, None, WsEchoService { closed_tx })
                                .await
                                .map_err(ntex::web::error::ErrorBadRequest)
                        }
                    }),
                )
            })
            .listen(listener, ntex::SharedCfg::default())
            .unwrap()
            .workers(1)
            .run();
            let _ = server.await;
        });
    });

    let port = addr_rx.await.unwrap();
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Open WebSocket inside a child fiber
    let ws_holder = Arc::new(std::sync::Mutex::new(None));
    let ws_holder_cb = Arc::clone(&ws_holder);
    let http_cb = http.clone();
    let fiber = ctx
        .components()
        .use_component(cordis_core::Component::new(move |child_ctx| {
            let scoped = http_cb.for_context(&child_ctx);
            let ws_url = format!("ws://127.0.0.1:{port}/ws");
            let ws = scoped
                .ws(&ws_url, None)
                .map_err(|e| cordis_core::CoreError::custom(e.to_string()))?;
            *ws_holder_cb.lock().unwrap() = Some(ws);
            Ok(EffectOutput::None)
        }))
        .unwrap();
    fiber.settle().await;

    let ws = ws_holder.lock().unwrap().clone().unwrap();
    ws.send(WsMessage::Text("hello".into())).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), ws.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply, WsMessage::Text("echo:hello".into()));

    // Disposing the fiber must close the WebSocket with code 1000
    fiber.dispose().await.unwrap();
    assert!(ws.is_closed());
    assert_eq!(ws.close_info().map(|(c, _)| c), Some(1000));

    let server_saw_code = tokio::time::timeout(Duration::from_secs(5), closed_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server_saw_code, Some(1000));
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

#[tokio::test]
async fn deterministic_config_decode_and_redirect_errors_perform_zero_retries() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let server_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&server_hits);
    let (base, server) = spawn_http_server(move |_, path, _, _| {
        let hits = Arc::clone(&hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if path == "/redirect-creds" {
                return (
                    302,
                    vec![(
                        "Location".into(),
                        "http://redir_user:redir_pass@example.com:8080/next".into(),
                    )],
                    Vec::new(),
                );
            }
            if path == "/redirect-invalid" {
                return (
                    302,
                    vec![(
                        "Location".into(),
                        "http://bad_user:bad_pass@bad host:99999/next".into(),
                    )],
                    Vec::new(),
                );
            }
            (
                200,
                vec![("Content-Type".into(), "application/json".into())],
                b"{not-valid-json".to_vec(),
            )
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let retry_cfg = RetryConfig {
        max_retries: Some(3),
        delay: Some(10),
        backoff_factor: Some(1.0),
        max_delay: Some(50),
        jitter: None,
        status_codes: None,
        methods: None,
    };

    // Count `http/fetch` invocations to verify 0 retries at the transport boundary.
    let fetch_attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&fetch_attempts);
    let _hook = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
            move |_payload, next| {
                let attempts = Arc::clone(&attempts_clone);
                Box::pin(async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            cordis_core::EventOptions::default(),
        )
        .unwrap();

    // 1. Invalid HTTP proxy descriptor -> ConfigError, 1 attempt (0 retries)
    let _bad_http_proxy = http
        .proxy(&["badhttp"], |_| ProxyDescriptor::Http {
            url: "not a valid proxy url".to_owned(),
        })
        .unwrap();
    fetch_attempts.store(0, Ordering::SeqCst);
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default()
                .proxy_agent("badhttp://127.0.0.1:8080")
                .retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);

    // 2. Unsupported custom proxy descriptor -> ConfigError, 1 attempt (0 retries)
    let _custom_proxy = http
        .proxy(&["ftpproxy"], |_| ProxyDescriptor::Custom {
            kind: "ftp".to_owned(),
            fields: Default::default(),
        })
        .unwrap();
    fetch_attempts.store(0, Ordering::SeqCst);
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default()
                .proxy_agent("ftpproxy://127.0.0.1:2121")
                .retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);

    // 3. Invalid HTTP method -> ConfigError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default()
                .method("BAD METHOD")
                .retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);

    // 4. RedirectMode::Error -> RedirectError, 1 attempt (0 retries), credentials redacted
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let mut redir_err_cfg = RequestConfig::default().retry(retry_cfg.clone());
    redir_err_cfg.redirect = RedirectMode::Error;
    let err = http
        .request(&format!("{base}/redirect-creds"), redir_err_cfg)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(!err.to_string().contains("redir_user"));
    assert!(!err.to_string().contains("redir_pass"));
    assert!(err.to_string().contains("http://example.com:8080/next"));

    // 5. Invalid Location header in RedirectMode::Follow -> RedirectError, 1 attempt (0 retries), credentials redacted
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http
        .request(
            &format!("{base}/redirect-invalid"),
            RequestConfig::default().retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(!err.to_string().contains("bad_user"));
    assert!(!err.to_string().contains("bad_pass"));
    assert!(err.to_string().contains("http://bad host:99999/next"));

    // 6. JSON decode failure -> DecodeError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http
        .get(
            &format!("{base}/bad-json"),
            RequestConfig::default()
                .response_type(ResponseType::Json)
                .retry(retry_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    assert!(err.meta().cause.is_some());

    // 7. Unknown custom responseType -> ConfigError, 1 attempt (0 retries)
    fetch_attempts.store(0, Ordering::SeqCst);
    server_hits.store(0, Ordering::SeqCst);
    let err = http
        .get(
            &format!("{base}/bad-json"),
            RequestConfig::default()
                .response_type(ResponseType::Custom("unknown_decoder".into()))
                .retry(retry_cfg),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(fetch_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);

    server.abort();
}

#[tokio::test]
async fn credential_redaction_in_proxy_errors_and_response_urls() {
    let (base, server) = spawn_http_server(|_, path, _, _| async move {
        if path == "/empty" {
            return (204, vec![], Vec::new());
        }
        (
            200,
            vec![("Content-Type".into(), "text/plain".into())],
            b"ok".to_vec(),
        )
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. Malformed proxyAgent URL -> ConfigError with credentials stripped
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default().proxy_agent("http://proxy_u:proxy_p@bad host:99999"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(!err.to_string().contains("proxy_u"));
    assert!(!err.to_string().contains("proxy_p"));
    assert!(err.to_string().contains("http://bad host:99999"));

    // 2. Unregistered proxy scheme with credentials -> ConfigError with credentials stripped
    let err = http
        .request(
            &format!("{base}/ok"),
            RequestConfig::default().proxy_agent("unknown://proxy_u:proxy_p@127.0.0.1:8080"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(!err.to_string().contains("proxy_u"));
    assert!(!err.to_string().contains("proxy_p"));
    assert!(err.to_string().contains("unknown://127.0.0.1:8080"));

    // 3. Direct request HttpResponse.url must strip embedded URL credentials
    let direct_url_with_creds = base.replace("http://", "http://alice:direct_secret@") + "/ok";
    let resp = http
        .request(&direct_url_with_creds, RequestConfig::default())
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(!resp.url.contains("alice"));
    assert!(!resp.url.contains("direct_secret"));
    assert_eq!(resp.url, format!("{base}/ok"));

    // 4. HTTP forward-proxy HttpResponse.url (both body and empty 204 responses) must strip credentials
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..2 {
            let (mut sock, _) = proxy_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains("/empty") {
                sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await
                .unwrap();
            }
        }
    });

    let proxy_url = format!("http://puser:ppass@127.0.0.1:{}", proxy_addr.port());
    let fwd_body_resp = http
        .request(
            "http://bob:fwd_secret@example.test/data",
            RequestConfig::default().proxy_agent(proxy_url.clone()),
        )
        .await
        .unwrap();
    assert_eq!(fwd_body_resp.status, 200);
    assert!(!fwd_body_resp.url.contains("bob"));
    assert!(!fwd_body_resp.url.contains("fwd_secret"));
    assert_eq!(fwd_body_resp.url, "http://example.test/data");
    assert_eq!(fwd_body_resp.text().await.unwrap(), "ok");

    let fwd_empty_resp = http
        .request(
            "http://bob:fwd_secret@example.test/empty",
            RequestConfig::default().proxy_agent(proxy_url),
        )
        .await
        .unwrap();
    assert_eq!(fwd_empty_resp.status, 204);
    assert!(!fwd_empty_resp.url.contains("bob"));
    assert!(!fwd_empty_resp.url.contains("fwd_secret"));
    assert_eq!(fwd_empty_resp.url, "http://example.test/empty");

    proxy_task.await.unwrap();
    server.abort();
}

#[tokio::test]
async fn body_timeout_triggers_on_stalled_body_resets_on_chunks_and_can_be_disabled() {
    use futures_util::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                match path {
                    "/stall-body" => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
                            )
                            .await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    "/active-chunks" => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        for part in ["a", "b", "c", "d"] {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            let frame = format!("{:x}\r\n{part}\r\n", part.len());
                            if sock.write_all(frame.as_bytes()).await.is_err() {
                                return;
                            }
                            let _ = sock.flush().await;
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                        let _ = sock.flush().await;
                    }
                    "/slow-once" => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_millis(160)).await;
                        let _ = sock.write_all(b"2\r\nok\r\n0\r\n\r\n").await;
                        let _ = sock.flush().await;
                    }
                    _ => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. Stalled body triggers HttpErrorCode::Timeout on .text()
    let start = std::time::Instant::now();
    let resp = http
        .request(
            &format!("{base}/stall-body"),
            RequestConfig::new().body_timeout(80),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    let err = resp.text().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "body_timeout took too long: {:?}",
        start.elapsed()
    );

    // 2. Stalled body triggers HttpErrorCode::Timeout on .bytes()
    let resp = http
        .request(
            &format!("{base}/stall-body"),
            RequestConfig::new().body_timeout(80),
        )
        .await
        .unwrap();
    let err = resp.bytes().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));

    // 3. Stalled body triggers HttpErrorCode::Timeout on streaming reads after first chunk
    let resp = http
        .request(
            &format!("{base}/stall-body"),
            RequestConfig::new().body_timeout(80),
        )
        .await
        .unwrap();
    let mut stream = resp.stream();
    let first = stream.next().await.unwrap().unwrap();
    assert_eq!(&first[..], b"hello");
    let second_err = stream.next().await.unwrap().unwrap_err();
    assert_eq!(second_err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(second_err.timeout_ms(), Some(80));

    // 4. Active chunk transfers reset the idle body_timeout timer (total ~240ms > 180ms timeout)
    let resp = http
        .request(
            &format!("{base}/active-chunks"),
            RequestConfig::new().body_timeout(180),
        )
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "abcd");

    // 5. body_timeout: Some(0) and None disable idle body timeouts
    let resp_zero = http
        .request(
            &format!("{base}/slow-once"),
            RequestConfig::new().body_timeout(0),
        )
        .await
        .unwrap();
    assert_eq!(resp_zero.text().await.unwrap(), "ok");

    let resp_none = http
        .request(&format!("{base}/slow-once"), RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(resp_none.text().await.unwrap(), "ok");

    server.abort();
}

#[tokio::test]
async fn headers_timeout_and_connect_timeout_enforce_independently() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/slow-headers" {
                    tokio::time::sleep(Duration::from_millis(140)).await;
                } else if path == "/stall-headers" {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. Stalled response headers trigger HttpErrorCode::Timeout within headers_timeout
    let start = std::time::Instant::now();
    let err = http
        .request(
            &format!("{base}/stall-headers"),
            RequestConfig::new()
                .connect_timeout(1000)
                .headers_timeout(80),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(80));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "headers_timeout took too long: {:?}",
        start.elapsed()
    );

    // 2. connect_timeout (60ms) does NOT prematurely abort headers that arrive in 140ms (< 1000ms headers_timeout)
    let resp = http
        .request(
            &format!("{base}/slow-headers"),
            RequestConfig::new()
                .connect_timeout(60)
                .headers_timeout(1000),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    server.abort();
}

#[tokio::test]
async fn configurable_redirect_mode_and_max_redirects_including_zero() {
    let (base, server) = spawn_http_server(|_, path, _, _| async move {
        match path.as_str() {
            "/hop0" => (302, vec![("Location".into(), "/hop1".into())], vec![]),
            "/hop1" => (302, vec![("Location".into(), "/hop2".into())], vec![]),
            "/hop2" => (302, vec![("Location".into(), "/final".into())], vec![]),
            "/final" => (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                b"reached-final".to_vec(),
            ),
            _ => (404, vec![], b"not found".to_vec()),
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            redirect: Some(RedirectMode::Manual),
            max_redirects: Some(2),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // 1. RequestConfig::new() inherits HttpConfig::redirect = Manual
    let manual_resp = http
        .request(&format!("{base}/hop0"), RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(manual_resp.status, 302);
    assert_eq!(manual_resp.headers.get("location"), Some("/hop1"));

    // 2. RequestConfig::redirect(Follow) overrides client-wide Manual, but hits HttpConfig::max_redirects = 2 on 3-hop chain
    let too_many = http
        .request(
            &format!("{base}/hop0"),
            RequestConfig::new().redirect(RedirectMode::Follow),
        )
        .await
        .unwrap_err();
    assert_eq!(too_many.code(), Some(HttpErrorCode::RedirectError));

    // 3. 2-hop chain (/hop1 -> /hop2 -> /final) succeeds with HttpConfig::max_redirects = 2
    let two_hops = http
        .request(
            &format!("{base}/hop1"),
            RequestConfig::new().redirect(RedirectMode::Follow),
        )
        .await
        .unwrap();
    assert_eq!(two_hops.status, 200);
    assert_eq!(two_hops.text().await.unwrap(), "reached-final");

    // 4. RequestConfig::max_redirects(3) overrides client-wide limit of 2 and reaches /final
    let three_hops = http
        .request(
            &format!("{base}/hop0"),
            RequestConfig::new()
                .redirect(RedirectMode::Follow)
                .max_redirects(3),
        )
        .await
        .unwrap();
    assert_eq!(three_hops.status, 200);
    assert_eq!(three_hops.text().await.unwrap(), "reached-final");

    // 5. RequestConfig::max_redirects(0) rejects the very first redirect hop
    let zero_hops = http
        .request(
            &format!("{base}/hop2"),
            RequestConfig::new()
                .redirect(RedirectMode::Follow)
                .max_redirects(0),
        )
        .await
        .unwrap_err();
    assert_eq!(zero_hops.code(), Some(HttpErrorCode::RedirectError));

    // 6. RequestConfig::redirect(Error) overrides client-wide Manual
    let err_mode = http
        .request(
            &format!("{base}/hop0"),
            RequestConfig::new().redirect(RedirectMode::Error),
        )
        .await
        .unwrap_err();
    assert_eq!(err_mode.code(), Some(HttpErrorCode::RedirectError));

    server.abort();
}

#[tokio::test]
async fn multi_value_headers_patch_merge_postcard_and_transport() {
    use cordis_http::{
        HeaderPatch, HttpHeaders, from_postcard_bytes, merge_headers, to_postcard_bytes,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. HeaderPatch::append / set / omit & HttpHeaders multi-value operations + postcard round-trip
    let patch1 = HeaderPatch::new()
        .set("X-Trace", "first")
        .append("Cookie", "a=1")
        .append("Cookie", "b=2")
        .append("Accept", "text/html")
        .append("Accept", "application/json");
    let patch2 = HeaderPatch::new()
        .append("cookie", "c=3")
        .set("x-trace", "replaced")
        .omit("x-removed");

    let encoded_patch = to_postcard_bytes(&patch1).expect("encode HeaderPatch");
    let decoded_patch: HeaderPatch =
        from_postcard_bytes(&encoded_patch).expect("decode HeaderPatch");
    assert_eq!(decoded_patch, patch1);

    let merged = merge_headers([&patch1, &patch2]);
    assert_eq!(merged.get("x-trace"), Some("replaced"));
    assert_eq!(merged.get("cookie"), Some("a=1"));
    assert_eq!(merged.get_all("cookie"), &["a=1", "b=2", "c=3"]);
    assert_eq!(merged.get_all("accept"), &["text/html", "application/json"]);
    assert_eq!(merged.get_all("missing"), &[] as &[String]);

    let encoded_headers = to_postcard_bytes(&merged).expect("encode HttpHeaders");
    let decoded_headers: HttpHeaders =
        from_postcard_bytes(&encoded_headers).expect("decode HttpHeaders");
    assert_eq!(decoded_headers, merged);

    // Round-trip through to_patch() preserves all multi-value entries
    let roundtrip = merge_headers([&merged.to_patch()]);
    assert_eq!(roundtrip.get_all("cookie"), &["a=1", "b=2", "c=3"]);
    assert_eq!(
        roundtrip.get_all("accept"),
        &["text/html", "application/json"]
    );

    // 2. End-to-end transport test: repeated request headers & repeated Set-Cookie response headers
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let raw_server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = raw_req;
        let resp = format!(
            "HTTP/1.1 200 OK\r\n\
             Set-Cookie: s1=alpha; Path=/\r\n\
             Set-Cookie: s2=beta; HttpOnly\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let cfg = RequestConfig::new()
        .append_header("cookie", "k1=v1")
        .append_header("cookie", "k2=v2")
        .append_header("x-multi", "one")
        .append_header("x-multi", "two");
    let resp = http
        .request(&format!("http://127.0.0.1:{}/multi", addr.port()), cfg)
        .await
        .unwrap();

    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.headers.get_all("set-cookie"),
        &["s1=alpha; Path=/", "s2=beta; HttpOnly"]
    );
    assert_eq!(resp.headers.get("set-cookie"), Some("s1=alpha; Path=/"));

    let echoed = resp.text().await.unwrap();
    let lower_echoed = echoed.to_ascii_lowercase();
    assert!(
        lower_echoed.contains("k1=v1") && lower_echoed.contains("k2=v2"),
        "expected both cookie values in request: {echoed}"
    );
    assert!(
        lower_echoed.contains("x-multi: one") && lower_echoed.contains("x-multi: two"),
        "expected both x-multi headers in request: {echoed}"
    );

    raw_server.await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn direct_fetch_and_websocket_reject_invalid_headers_with_config_error() {
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Direct fetch: invalid header name
    let bad_name_err = http
        .request(
            "http://127.0.0.1:1/test",
            RequestConfig::new().header("X-Bad Name", "ok"),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_name_err.code(), Some(HttpErrorCode::ConfigError));

    // Direct fetch: invalid header value (CRLF injection)
    let bad_val_err = http
        .request(
            "http://127.0.0.1:1/test",
            RequestConfig::new().header("X-Test", "ok\r\nX-Injected: 1"),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_val_err.code(), Some(HttpErrorCode::ConfigError));

    // WebSocket: invalid header name
    let bad_ws_name_cfg = HttpConfig {
        headers: HeaderPatch::new().set("X-Bad:Name", "ok"),
        ..HttpConfig::default()
    };
    let ws_name_err = http
        .ws("ws://127.0.0.1:1/ws", Some(bad_ws_name_cfg))
        .unwrap_err();
    match ws_name_err {
        cordis_http::WsOpenError::Http(e) => {
            assert_eq!(e.code(), Some(HttpErrorCode::ConfigError));
        }
        other => panic!("expected WsOpenError::Http(ConfigError), got {other:?}"),
    }

    // WebSocket: invalid header value (CRLF injection)
    let bad_ws_val_cfg = HttpConfig {
        headers: HeaderPatch::new().set("X-Test", "ok\r\nEvil: 1"),
        ..HttpConfig::default()
    };
    let ws_val_err = http
        .ws("ws://127.0.0.1:1/ws", Some(bad_ws_val_cfg))
        .unwrap_err();
    match ws_val_err {
        cordis_http::WsOpenError::Http(e) => {
            assert_eq!(e.code(), Some(HttpErrorCode::ConfigError));
        }
        other => panic!("expected WsOpenError::Http(ConfigError), got {other:?}"),
    }

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn direct_fetch_honors_keep_alive_false_with_connection_close() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let head = String::from_utf8_lossy(&buf).into_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                head.len(),
                head
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            keep_alive: Some(false),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let echoed1 = http
        .get(
            &format!("http://127.0.0.1:{}/close-default", addr.port()),
            RequestConfig::default(),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert!(
        echoed1.to_ascii_lowercase().contains("connection: close"),
        "expected Connection: close when keep_alive=Some(false), got:\n{echoed1}"
    );

    // Explicit Connection: keep-alive header is not overridden with Connection: close.
    let echoed2 = http
        .get(
            &format!("http://127.0.0.1:{}/explicit-conn", addr.port()),
            RequestConfig::new().header("Connection", "keep-alive"),
        )
        .await
        .unwrap()
        .into_text()
        .unwrap();
    assert!(
        !echoed2.to_ascii_lowercase().contains("connection: close"),
        "expected explicit Connection header not to be overridden with close, got:\n{echoed2}"
    );

    server.await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn websocket_connect_timeout_aborts_stalled_upgrade() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let Ok((sock, _)) = listener.accept().await else {
            return;
        };
        // Accept TCP and stall upgrade response forever.
        let _keep_open = sock;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    let start = std::time::Instant::now();
    let ws = http
        .ws(
            &format!("ws://127.0.0.1:{port}/stalled"),
            Some(HttpConfig {
                timeout: Some(120),
                ..HttpConfig::default()
            }),
        )
        .unwrap();

    let item = ws.recv().await.expect("expected timeout error item");
    let err = item.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err.timeout_ms(), Some(120));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "WebSocket connect timeout took too long: {:?}",
        start.elapsed()
    );
    assert!(ws.is_closed());

    server.abort();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn websocket_reassembles_continuation_frames_and_tears_down_cleanly_on_silent_peer() {
    struct FragmentedAndSilentCloseService;

    impl ntex::Service<ntex::web::ws::WsSink, ntex::ws::Frame> for FragmentedAndSilentCloseService {
        type Res = Option<ntex::ws::Message>;
        type Error = std::io::Error;

        async fn call(
            &self,
            frame: ntex::ws::Frame,
            ctx: ntex::service::Ctx<'_, Self, ntex::web::ws::WsSink>,
        ) -> Result<Self::Res, Self::Error> {
            match frame {
                ntex::ws::Frame::Text(bytes) if bytes.as_ref() == b"send-fragments" => {
                    let sink = ctx.st();
                    // Fragmented UTF-8 text ("héllo 🚀") with an interleaved Ping control frame.
                    let text = "héllo 🚀".as_bytes();
                    sink.send(ntex::ws::Message::Continuation(ntex::ws::Item::FirstText(
                        ntex::util::Bytes::copy_from_slice(&text[..2]),
                    )))
                    .await
                    .unwrap();
                    sink.send(ntex::ws::Message::Ping(ntex::util::Bytes::from_static(
                        b"mid-ping",
                    )))
                    .await
                    .unwrap();
                    sink.send(ntex::ws::Message::Continuation(ntex::ws::Item::Continue(
                        ntex::util::Bytes::copy_from_slice(&text[2..7]),
                    )))
                    .await
                    .unwrap();
                    sink.send(ntex::ws::Message::Continuation(ntex::ws::Item::Last(
                        ntex::util::Bytes::copy_from_slice(&text[7..]),
                    )))
                    .await
                    .unwrap();

                    // Fragmented binary message.
                    sink.send(ntex::ws::Message::Continuation(
                        ntex::ws::Item::FirstBinary(ntex::util::Bytes::from_static(&[10, 20])),
                    ))
                    .await
                    .unwrap();
                    sink.send(ntex::ws::Message::Continuation(ntex::ws::Item::Last(
                        ntex::util::Bytes::from_static(&[30, 40]),
                    )))
                    .await
                    .unwrap();
                    Ok(None)
                }
                // Deliberately ignore Close frames (silent peer) to test bounded reader teardown.
                ntex::ws::Frame::Close(_) => Ok(None),
                _ => Ok(None),
            }
        }
    }

    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel::<u16>();
    std::thread::spawn(move || {
        let sys = ntex::rt::System::new("test-ws-frag-srv", ntex::rt::DefaultRuntime);
        sys.block_on(async move {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let _ = addr_tx.send(port);

            let server = ntex::web::HttpServer::new(async move |_| {
                ntex::web::App::new().route(
                    "/ws",
                    ntex::web::get().to(move |req: ntex::web::HttpRequest| async move {
                        ntex::web::ws::start(&req, None, FragmentedAndSilentCloseService)
                            .await
                            .map_err(ntex::web::error::ErrorBadRequest)
                    }),
                )
            })
            .listen(listener, ntex::SharedCfg::default())
            .unwrap()
            .workers(1)
            .run();
            let _ = server.await;
        });
    });

    let port = addr_rx.await.unwrap();
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let ws = http.ws(&format!("ws://127.0.0.1:{port}/ws"), None).unwrap();

    ws.send(WsMessage::Text("send-fragments".to_owned()))
        .unwrap();

    // 1. Interleaved Ping arrives before final text fragment.
    let m1 = tokio::time::timeout(Duration::from_secs(3), ws.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(m1, WsMessage::Ping(b"mid-ping".to_vec()));

    // 2. Reassembled UTF-8 text message.
    let m2 = tokio::time::timeout(Duration::from_secs(3), ws.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(m2, WsMessage::Text("héllo 🚀".to_owned()));

    // 3. Reassembled binary message.
    let m3 = tokio::time::timeout(Duration::from_secs(3), ws.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(m3, WsMessage::Binary(vec![10, 20, 30, 40]));

    // 4. Close the continuation server WS cleanly.
    ws.close(1000, "done");

    // 5. Close against a genuinely silent raw TCP WebSocket peer that completes the 101
    //    handshake and then never sends a Close frame or closes TCP.
    fn sha1_digest(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let bit_len = (data.len() as u64) * 8;
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    chunk[4 * i],
                    chunk[4 * i + 1],
                    chunk[4 * i + 2],
                    chunk[4 * i + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                    _ => (b ^ c ^ d, 0xCA62C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    let silent_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent_listener.local_addr().unwrap().port();
    let (upgraded_tx, upgraded_rx) = tokio::sync::oneshot::channel::<()>();
    let silent_server = tokio::spawn(async move {
        let (mut sock, _) = silent_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let req_str = String::from_utf8_lossy(&buf);
        let ws_key = req_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_owned())
            })
            .expect("missing Sec-WebSocket-Key");
        let accept_src = format!("{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            sha1_digest(accept_src.as_bytes()),
        );
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        let _ = upgraded_tx.send(());
        // Stay completely silent — never send a Close frame or close TCP.
        let mut drain = [0u8; 256];
        let _ = sock.read(&mut drain).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let silent_ws = http
        .ws(&format!("ws://127.0.0.1:{silent_port}/silent"), None)
        .unwrap();
    upgraded_rx.await.unwrap();

    let close_start = std::time::Instant::now();
    silent_ws.close(1000, "silent-peer-close");
    let after_close = tokio::time::timeout(Duration::from_secs(1), silent_ws.recv())
        .await
        .expect("reader task did not terminate promptly on close against silent peer");
    assert!(
        after_close.is_none(),
        "expected stream termination (None), got {after_close:?}"
    );
    assert!(silent_ws.is_closed());
    assert!(
        close_start.elapsed() < Duration::from_secs(1),
        "silent-peer close teardown took too long: {:?}",
        close_start.elapsed()
    );

    silent_server.abort();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn head_validates_status_by_default_and_respects_custom_validator() {
    let (base, server) = spawn_http_server(|method, path, _, _| async move {
        assert_eq!(method, "HEAD");
        match path.as_str() {
            "/ok" => (200, vec![("X-Head-Status".into(), "ok".into())], Vec::new()),
            "/missing" => (
                404,
                vec![("X-Head-Status".into(), "missing".into())],
                Vec::new(),
            ),
            "/boom" => (
                500,
                vec![("X-Head-Status".into(), "boom".into())],
                Vec::new(),
            ),
            _ => (204, vec![], Vec::new()),
        }
    })
    .await;

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // 2xx succeeds and returns headers.
    let ok_headers = http
        .head("/ok", RequestConfig::default())
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(ok_headers.get("x-head-status"), Some("ok"));

    // 4xx fails with StatusError by default.
    let err_404 = http
        .head("/missing", RequestConfig::default())
        .await
        .unwrap_err();
    assert_eq!(err_404.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err_404.status(), Some(404));

    // 5xx fails with StatusError by default.
    let err_500 = http
        .head("/boom", RequestConfig::default())
        .await
        .unwrap_err();
    assert_eq!(err_500.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err_500.status(), Some(500));

    // Custom validate_status override allows 4xx and 5xx and returns headers.
    let headers_404 = http
        .head(
            "/missing",
            RequestConfig::default().validate_status(|s| s == 404),
        )
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(headers_404.get("x-head-status"), Some("missing"));

    let headers_500 = http
        .head(
            "/boom",
            RequestConfig::default().validate_status(|s| s == 500),
        )
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(headers_500.get("x-head-status"), Some("boom"));

    server.abort();
}

/// Performs a minimal RFC 6455 server-side WebSocket handshake over a raw TCP stream.
async fn accept_raw_ws_handshake(sock: &mut tokio::net::TcpStream) {
    fn sha1_digest(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let mut msg = data.to_vec();
        let bit_len = (data.len() as u64) * 8;
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    chunk[4 * i],
                    chunk[4 * i + 1],
                    chunk[4 * i + 2],
                    chunk[4 * i + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
            for (i, &word) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                    _ => (b ^ c ^ d, 0xCA62C1D6u32),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(word);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0, "EOF before WebSocket handshake completed");
        buf.extend_from_slice(&tmp[..n]);
    }
    let req_str = String::from_utf8_lossy(&buf);
    let ws_key = req_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim().to_owned())
        })
        .expect("missing Sec-WebSocket-Key");
    let accept_src = format!("{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        sha1_digest(accept_src.as_bytes()),
    );
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    sock.write_all(resp.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();
}

#[tokio::test]
async fn websocket_drop_without_close_terminates_reader_and_closes_peer_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (upgraded_tx, upgraded_rx) = tokio::sync::oneshot::channel::<()>();
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        accept_raw_ws_handshake(&mut sock).await;
        let _ = upgraded_tx.send(());
        // Never send any frames; wait for client drop to close the TCP socket.
        let mut buf = [0u8; 256];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = eof_tx.send(());
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let transport = NtexHttpTransport::with_workers(1);
    let ws = transport
        .open_websocket(
            url::Url::parse(&format!("ws://127.0.0.1:{port}/drop-test")).unwrap(),
            cordis_http::WebSocketInit::default(),
            None,
        )
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), upgraded_rx)
        .await
        .expect("handshake should complete")
        .unwrap();

    // Drop ClientWebSocket WITHOUT calling close().
    drop(ws);

    tokio::time::timeout(Duration::from_secs(2), eof_rx)
        .await
        .expect("dropping ClientWebSocket must promptly close the peer TCP connection")
        .unwrap();

    server.abort();
    transport.close();
}

#[tokio::test]
async fn websocket_single_frame_invalid_utf8_text_is_rejected_with_1007() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (peer_close_tx, peer_close_rx) = tokio::sync::oneshot::channel::<Option<u16>>();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        accept_raw_ws_handshake(&mut sock).await;

        // Send a single unmasked FIN+Text frame (0x81) with 2 invalid UTF-8 bytes: [0xff, 0xfe].
        sock.write_all(&[0x81, 0x02, 0xff, 0xfe]).await.unwrap();
        sock.flush().await.unwrap();

        // Read the client's Close frame and extract its close code if present.
        let mut received = Vec::new();
        let mut tmp = [0u8; 256];
        while received.len() < 8 {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => received.extend_from_slice(&tmp[..n]),
            }
        }
        let close_code = if received.len() >= 8 && (received[0] & 0x0f) == 0x08 {
            let masked = (received[1] & 0x80) != 0;
            let len = (received[1] & 0x7f) as usize;
            if masked && len >= 2 && received.len() >= 6 + 2 {
                let mask = &received[2..6];
                let b0 = received[6] ^ mask[0];
                let b1 = received[7] ^ mask[1];
                Some(u16::from_be_bytes([b0, b1]))
            } else {
                None
            }
        } else {
            None
        };
        let _ = peer_close_tx.send(close_code);
    });

    let transport = NtexHttpTransport::with_workers(1);
    let ws = transport
        .open_websocket(
            url::Url::parse(&format!("ws://127.0.0.1:{port}/invalid-utf8")).unwrap(),
            cordis_http::WebSocketInit::default(),
            None,
        )
        .unwrap();

    let first = tokio::time::timeout(Duration::from_secs(3), ws.recv())
        .await
        .expect("should receive UTF-8 protocol error promptly")
        .expect("should yield Some(Err(_))");
    let err =
        first.expect_err("invalid UTF-8 single-frame text must be rejected, not lossy-decoded");
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    assert!(
        err.to_string().to_ascii_lowercase().contains("utf-8"),
        "expected UTF-8 error message, got: {err}"
    );
    assert!(ws.is_closed());
    assert_eq!(ws.close_info().map(|(c, _)| c), Some(1007));

    let server_saw_code = tokio::time::timeout(Duration::from_secs(3), peer_close_rx)
        .await
        .expect("server should observe client close frame")
        .unwrap();
    assert_eq!(server_saw_code, Some(1007));

    server.abort();
    transport.close();
}

#[tokio::test]
async fn websocket_bounded_channels_handle_bursty_traffic_and_backpressured_close() {
    const BURST_COUNT: usize = 200;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (all_sent_tx, all_sent_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        accept_raw_ws_handshake(&mut sock).await;

        // Burst more frames than the bounded incoming channel capacity (64) without waiting.
        for i in 0..BURST_COUNT {
            let payload = format!("msg-{i}");
            let len = payload.len() as u8;
            let mut frame = Vec::with_capacity(2 + payload.len());
            frame.push(0x81); // FIN + Text
            frame.push(len);
            frame.extend_from_slice(payload.as_bytes());
            sock.write_all(&frame).await.unwrap();
        }
        sock.flush().await.unwrap();
        let _ = all_sent_tx.send(());

        // Wait until client closes.
        let mut drain = [0u8; 256];
        while let Ok(n) = sock.read(&mut drain).await {
            if n == 0 {
                break;
            }
        }
    });

    let transport = NtexHttpTransport::with_workers(1);
    let ws = transport
        .open_websocket(
            url::Url::parse(&format!("ws://127.0.0.1:{port}/burst")).unwrap(),
            cordis_http::WebSocketInit::default(),
            None,
        )
        .unwrap();

    // Wait briefly so the server fills the bounded incoming channel and exercises backpressure,
    // then drain all 200 messages in order.
    tokio::time::sleep(Duration::from_millis(50)).await;
    for i in 0..BURST_COUNT {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.recv())
            .await
            .expect("recv should not stall while draining burst")
            .expect("stream should not terminate early")
            .unwrap();
        assert_eq!(msg, WsMessage::Text(format!("msg-{i}")));
    }
    tokio::time::timeout(Duration::from_secs(3), all_sent_rx)
        .await
        .expect("server should finish sending burst once consumer drains")
        .unwrap();

    // Verify bounded outgoing send queue returns a clean error (no panic) if saturated,
    // and close() still succeeds cleanly without dropping the close signal.
    let mut hit_backpressure = false;
    for i in 0..512 {
        if let Err(err) = ws.send(WsMessage::Text(format!("out-{i}"))) {
            assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
            hit_backpressure = true;
            break;
        }
    }
    // Whether or not the worker drained fast enough to avoid filling 64 slots, close() must
    // cleanly transition the socket to closed.
    let _ = hit_backpressure;
    ws.close(1000, "burst-done");
    assert!(ws.is_closed());
    assert_eq!(ws.close_info().map(|(c, _)| c), Some(1000));

    server.abort();
    transport.close();
}

#[tokio::test]
async fn ws_auto_replies_single_pong_and_echoes_peer_close_without_double_echo() {
    type CloseFrameLog = Arc<std::sync::Mutex<Vec<Option<(u16, String)>>>>;

    let pongs = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let peer_close_echoes: CloseFrameLog = Arc::new(std::sync::Mutex::new(Vec::new()));
    let client_close_frames: CloseFrameLog = Arc::new(std::sync::Mutex::new(Vec::new()));

    struct ControlFrameProbeService {
        pongs: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        peer_close_echoes: CloseFrameLog,
        client_close_frames: CloseFrameLog,
        mode: &'static str,
    }

    impl ntex::service::Service<ntex::web::ws::WsSink, ntex::ws::Frame> for ControlFrameProbeService {
        type Res = Option<ntex::ws::Message>;
        type Error = std::io::Error;

        async fn call(
            &self,
            frame: ntex::ws::Frame,
            ctx: ntex::service::Ctx<'_, Self, ntex::web::ws::WsSink>,
        ) -> Result<Self::Res, Self::Error> {
            match frame {
                ntex::ws::Frame::Text(bytes) if bytes.as_ref() == b"trigger-ping" => {
                    let sink = ctx.st();
                    sink.send(ntex::ws::Message::Ping(ntex::util::Bytes::from_static(
                        b"ping-payload-42",
                    )))
                    .await
                    .unwrap();
                    Ok(None)
                }
                ntex::ws::Frame::Text(bytes) if bytes.as_ref() == b"trigger-peer-close" => {
                    let sink = ctx.st();
                    sink.send(ntex::ws::Message::Close(Some(ntex::ws::CloseReason {
                        code: ntex::ws::CloseCode::Other(4001),
                        description: Some("peer-shutdown".to_owned()),
                    })))
                    .await
                    .unwrap();
                    Ok(None)
                }
                ntex::ws::Frame::Pong(bytes) => {
                    self.pongs.lock().unwrap().push(bytes.to_vec());
                    Ok(None)
                }
                ntex::ws::Frame::Close(reason) => {
                    let parsed = reason
                        .as_ref()
                        .map(|r| (u16::from(r.code), r.description.clone().unwrap_or_default()));
                    if self.mode == "peer-close" {
                        self.peer_close_echoes.lock().unwrap().push(parsed);
                        Ok(None)
                    } else {
                        self.client_close_frames.lock().unwrap().push(parsed);
                        // Echo Close back to client; client must NOT echo a second Close frame.
                        Ok(Some(ntex::ws::Message::Close(reason)))
                    }
                }
                _ => Ok(None),
            }
        }
    }

    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel::<u16>();
    let pongs_srv = Arc::clone(&pongs);
    let peer_close_srv = Arc::clone(&peer_close_echoes);
    let client_close_srv = Arc::clone(&client_close_frames);
    std::thread::spawn(move || {
        let sys = ntex::rt::System::new("test-ws-ctrl-srv", ntex::rt::DefaultRuntime);
        sys.block_on(async move {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let _ = addr_tx.send(port);

            let server = ntex::web::HttpServer::new(async move |_| {
                let p1 = Arc::clone(&pongs_srv);
                let pc1 = Arc::clone(&peer_close_srv);
                let cc1 = Arc::clone(&client_close_srv);
                let p2 = Arc::clone(&pongs_srv);
                let pc2 = Arc::clone(&peer_close_srv);
                let cc2 = Arc::clone(&client_close_srv);
                ntex::web::App::new()
                    .route(
                        "/peer-close",
                        ntex::web::get().to(move |req: ntex::web::HttpRequest| {
                            let p = Arc::clone(&p1);
                            let pc = Arc::clone(&pc1);
                            let cc = Arc::clone(&cc1);
                            async move {
                                ntex::web::ws::start(
                                    &req,
                                    None,
                                    ControlFrameProbeService {
                                        pongs: p,
                                        peer_close_echoes: pc,
                                        client_close_frames: cc,
                                        mode: "peer-close",
                                    },
                                )
                                .await
                                .map_err(ntex::web::error::ErrorBadRequest)
                            }
                        }),
                    )
                    .route(
                        "/client-close",
                        ntex::web::get().to(move |req: ntex::web::HttpRequest| {
                            let p = Arc::clone(&p2);
                            let pc = Arc::clone(&pc2);
                            let cc = Arc::clone(&cc2);
                            async move {
                                ntex::web::ws::start(
                                    &req,
                                    None,
                                    ControlFrameProbeService {
                                        pongs: p,
                                        peer_close_echoes: pc,
                                        client_close_frames: cc,
                                        mode: "client-close",
                                    },
                                )
                                .await
                                .map_err(ntex::web::error::ErrorBadRequest)
                            }
                        }),
                    )
            })
            .listen(listener, ntex::SharedCfg::default())
            .unwrap()
            .workers(1)
            .run();
            let _ = server.await;
        });
    });

    let port = addr_rx.await.unwrap();
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // 1. Incoming Frame::Ping produces exactly one matching Message::Pong on the wire
    //    AND still delivers WsMessage::Ping to recv().
    let ws1 = http
        .ws(&format!("ws://127.0.0.1:{port}/peer-close"), None)
        .unwrap();
    ws1.ready().await.unwrap();
    ws1.send(WsMessage::Text("trigger-ping".to_owned()))
        .unwrap();

    let ping_msg = tokio::time::timeout(Duration::from_secs(3), ws1.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ping_msg, WsMessage::Ping(b"ping-payload-42".to_vec()));

    // Wait briefly for server to observe the automatic Pong frame.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if !pongs.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for automatic Pong reply"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        *pongs.lock().unwrap(),
        vec![b"ping-payload-42".to_vec()],
        "expected exactly one matching Pong reply per Ping"
    );

    // 2. Peer-initiated Frame::Close causes execute_websocket to echo exactly one
    //    matching Close frame before closing TCP.
    ws1.send(WsMessage::Text("trigger-peer-close".to_owned()))
        .unwrap();
    let close_msg = tokio::time::timeout(Duration::from_secs(3), ws1.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        close_msg,
        WsMessage::Close {
            code: 4001,
            reason: "peer-shutdown".to_owned(),
        }
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if !peer_close_echoes.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for peer-initiated Close echo"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        *peer_close_echoes.lock().unwrap(),
        vec![Some((4001, String::new()))],
        "expected exactly one echoed Close frame on peer-initiated close"
    );

    // 3. Client-initiated close must NOT echo a second Close frame when the peer replies with Close.
    let ws2 = http
        .ws(&format!("ws://127.0.0.1:{port}/client-close"), None)
        .unwrap();
    ws2.ready().await.unwrap();
    ws2.close(1000, "client-bye");

    let echoed = tokio::time::timeout(Duration::from_secs(3), ws2.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        echoed,
        WsMessage::Close {
            code: 1000,
            reason: "client-bye".to_owned(),
        }
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        *client_close_frames.lock().unwrap(),
        vec![Some((1000, "client-bye".to_owned()))],
        "client-initiated close must not echo a duplicate Close frame"
    );

    ctx.fiber().dispose().await.unwrap();
}
