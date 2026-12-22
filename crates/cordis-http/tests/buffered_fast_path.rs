#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, EventOptions};
use cordis_http::{
    AbortController, HeaderPatch, Http, HttpConfig, HttpErrorCode, HttpFetchEvent, HttpResponse,
    RedirectMode, RequestConfig,
};
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn read_http_request_head(sock: &mut tokio::net::TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf).into_owned());
        }
    }
}

#[tokio::test]
async fn inline_buffered_fast_path_handles_empty_small_boundary_timeout_abort_and_limits() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                loop {
                    let Some(req) = read_http_request_head(&mut sock).await else {
                        return;
                    };
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");

                    match (method, path) {
                        ("GET", "/empty-204") => {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
                                )
                                .await;
                        }
                        ("GET", "/empty-cl0") => {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                                )
                                .await;
                        }
                        ("HEAD", "/head") => {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: keep-alive\r\n\r\n",
                                )
                                .await;
                        }
                        ("GET", "/small-json") => {
                            let body = br#"{"ok":true,"n":42}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(body).await;
                        }
                        ("GET", "/exact-64k") => {
                            let body = vec![b'a'; 64 * 1024];
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            // Deliver in two TCP writes to exercise multi-chunk inline buffering.
                            let _ = sock.write_all(&body[..16 * 1024]).await;
                            let _ = sock.flush().await;
                            let _ = sock.write_all(&body[16 * 1024..]).await;
                        }
                        ("GET", "/large-96k") => {
                            let body = vec![b'z'; 96 * 1024];
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                        }
                        ("GET", "/stall-bounded") => {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello",
                                )
                                .await;
                            let _ = sock.flush().await;
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            return;
                        }
                        ("GET", "/sse-small") => {
                            let body = b"event: ping\ndata: hi\n\n";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(body).await;
                            return;
                        }
                        _ => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // 1. Empty responses (204, Content-Length: 0, HEAD)
    let r204 = http
        .request("/empty-204", RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(r204.status, 204);
    assert!(r204.bytes().await.unwrap().is_empty());

    let rcl0 = http
        .request("/empty-cl0", RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(rcl0.status, 200);
    assert!(rcl0.bytes().await.unwrap().is_empty());

    let rhead = http
        .request("/head", RequestConfig::new().method("HEAD"))
        .await
        .unwrap();
    assert_eq!(rhead.status, 200);
    assert!(rhead.bytes().await.unwrap().is_empty());

    // 2. Small bounded JSON response
    let rjson = http
        .request("/small-json", RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(rjson.status, 200);
    let val: serde_json::Value = rjson.json().await.unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["n"], 42);

    // 3. Exact 64 KiB boundary (multi-chunk inline buffering) + max_body_bytes enforcement
    let r64k = http
        .request("/exact-64k", RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(r64k.bytes().await.unwrap().len(), 64 * 1024);

    let err_limit = http
        .request("/exact-64k", RequestConfig::new().max_body_bytes(1024))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap_err();
    assert_eq!(err_limit.code(), Some(HttpErrorCode::DecodeError));

    // 4. Large (> 64 KiB) response falls back to streaming path seamlessly
    let r96k = http
        .request("/large-96k", RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(r96k.bytes().await.unwrap().len(), 96 * 1024);

    // 5. Stalled bounded response honors body_timeout without hanging
    let start = std::time::Instant::now();
    let r_timeout = http
        .request("/stall-bounded", RequestConfig::new().body_timeout(80))
        .await
        .unwrap();
    assert_eq!(r_timeout.status, 200);
    let err_timeout = r_timeout.text().await.unwrap_err();
    assert_eq!(err_timeout.code(), Some(HttpErrorCode::Timeout));
    assert_eq!(err_timeout.timeout_ms(), Some(80));
    assert!(start.elapsed() < Duration::from_secs(1));

    // 6. Stalled bounded response honors AbortSignal
    let ctrl = AbortController::new();
    let ctrl_bg = ctrl.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        ctrl_bg.abort("inline-body-abort");
    });
    let err_abort = match http
        .request("/stall-bounded", RequestConfig::new().signal(ctrl.signal()))
        .await
    {
        Ok(resp) => resp.text().await.unwrap_err(),
        Err(err) => err,
    };
    assert_eq!(err_abort.code(), Some(HttpErrorCode::Aborted));
    assert!(err_abort.to_string().contains("inline-body-abort"));

    // 7. SSE response preserves event_stream() semantics
    let r_sse = http
        .request("/sse-small", RequestConfig::new())
        .await
        .unwrap();
    let mut sse = r_sse.event_stream();
    let ev = sse.next().await.unwrap().unwrap();
    assert_eq!(ev.event, "ping");
    assert_eq!(ev.data, "hi");
    assert!(sse.next().await.is_none());

    server.abort();
}

#[tokio::test]
async fn http_request_fast_path_without_and_with_external_fetch_listeners() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Some(req) = read_http_request_head(&mut sock).await else {
                    return;
                };
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let has_default_hdr = req
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("x-client-default: preserved"));
                let has_hook_hdr = req
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("x-hook-injected: yes"));

                match path {
                    "/echo" => {
                        let body = format!("default={has_default_hdr},hook={has_hook_hdr}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    "/redir" => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nLocation: /echo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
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
    let http = Http::register(
        &ctx,
        HttpConfig {
            base_url: Some(base),
            headers: HeaderPatch::new().set("X-Client-Default", "preserved"),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // 1. Without external http/fetch listeners: fast path preserves default headers and skips hook wrapper
    let body = http
        .get("/echo")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "default=true,hook=false");

    // 2. Without external listeners: RedirectMode::Follow with max_redirects == 0 errors on redirect
    let err = http
        .request(
            "/redir",
            RequestConfig::new()
                .redirect(RedirectMode::Follow)
                .max_redirects(0),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));

    // 3. Without external listeners: RedirectMode::Follow succeeds when hops allowed
    let redirected = http
        .get("/redir")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(redirected, "default=true,hook=false");

    // 4. Built-in data: URL handler still works when no external listeners are registered
    let data_text = http
        .get("data:text/plain,fast-path-data")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(data_text, "fast-path-data");

    // 5. Attaching an external http/fetch listener engages full cascade semantics
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook_calls_inner = Arc::clone(&hook_calls);
    let guard = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
            move |payload, next| {
                let calls = Arc::clone(&hook_calls_inner);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    if payload.url.path() == "/short-circuit" {
                        return Ok(Ok(HttpResponse::new(200, "OK", b"from-hook".as_slice())
                            .with_header("content-type", "text/plain")));
                    }
                    payload
                        .init
                        .lock()
                        .unwrap()
                        .headers
                        .set("X-Hook-Injected", "yes");
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let body_with_hook = http
        .get("/echo")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body_with_hook, "default=true,hook=true");
    assert_eq!(hook_calls.load(Ordering::SeqCst), 1);

    let short_circuited = http
        .get("/short-circuit")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(short_circuited, "from-hook");
    assert_eq!(hook_calls.load(Ordering::SeqCst), 2);

    // 6. Disposing the external listener returns to the zero-hook fast path
    guard.dispose().await.unwrap();
    let body_after_dispose = http
        .get("/echo")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body_after_dispose, "default=true,hook=false");
    assert_eq!(hook_calls.load(Ordering::SeqCst), 2);

    server.abort();
}
