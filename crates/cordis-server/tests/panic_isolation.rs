#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Arc, Mutex};

use cordis_core::{Context, EventOptions};
use cordis_server::{
    ErrorFormat, HttpResponseData, InjectRequest, RouteHooks, RouteOptions, Server, ServerConfig,
    ServerErrorEvent, ServerLogger, ServerRequestEvent, ServerRouteRequestEvent,
};
use sonic_rs::JsonValueTrait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<String> {
        let lower = name.to_ascii_lowercase();
        let vals: Vec<&str> = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.join(", "))
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> sonic_rs::Value {
        sonic_rs::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON body {:?}: {e}", self.text()))
    }
}

/// Sends an HTTP/1.1 request over an existing keep-alive `TcpStream` and reads
/// a single Content-Length framed response so the connection can be reused.
async fn send_keep_alive_request(
    stream: &mut TcpStream,
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> RawHttpResponse {
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n");
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write request head");
    if let Some(b) = body {
        stream.write_all(b).await.expect("write request body");
    }
    stream.flush().await.expect("flush request");

    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream
            .read(&mut tmp)
            .await
            .expect("read response headers from keep-alive stream");
        assert!(n > 0, "server closed connection prematurely: {buf:?}");
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end]).expect("utf8 response head");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_owned();
            let val = v.trim().to_owned();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().expect("numeric content-length");
            }
            headers.push((key, val));
        }
    }

    let body_start = header_end + 4;
    let total_needed = body_start + content_length;
    while buf.len() < total_needed {
        let n = stream
            .read(&mut tmp)
            .await
            .expect("read response body from keep-alive stream");
        assert!(n > 0, "server closed connection mid-body");
        buf.extend_from_slice(&tmp[..n]);
    }

    RawHttpResponse {
        status,
        headers,
        body: buf[body_start..total_needed].to_vec(),
    }
}

#[tokio::test]
async fn live_ntex_handler_panic_returns_sanitized_500_and_preserves_keep_alive() {
    let ctx = Context::new();
    let logged_requests: Arc<Mutex<Vec<(String, String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
    let logged_errors: Arc<Mutex<Vec<(String, u16, String)>>> = Arc::new(Mutex::new(Vec::new()));

    let req_log_ref = Arc::clone(&logged_requests);
    let err_log_ref = Arc::clone(&logged_errors);
    let logger = ServerLogger::new(|_| {})
        .with_request_logger(move |entry| {
            req_log_ref.lock().unwrap().push((
                entry.method.clone(),
                entry.path.clone(),
                entry.status,
            ));
        })
        .with_error_logger(move |entry| {
            err_log_ref.lock().unwrap().push((
                entry.path.clone(),
                entry.status,
                entry.message.clone(),
            ));
        });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    server
        .get(
            &ctx,
            "/panic-str",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    // Partial response mutation before panic must be reset.
                    res.set_status(201);
                    res.set_header("x-partial", "should-be-cleared");
                    res.text("partial leak");
                    panic!("super-secret-db-password-str");
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/panic-string",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    let secret = String::from("super-secret-token-owned");
                    panic!("{secret}");
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/panic-non-string",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    std::panic::panic_any(12345usize);
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .post(
            &ctx,
            "/panic-lazy-body",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let body = req.text().await?;
                    panic!("lazy-body-secret:{body}");
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/ok",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "healthy"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect keep-alive tcp");

    // 1. Panicking route handler (&str) returns sanitized 500 with partial state cleared.
    let r1 = send_keep_alive_request(&mut stream, port, "GET", "/panic-str", None).await;
    assert_eq!(r1.status, 500);
    assert!(r1.header("x-partial").is_none());
    assert!(!r1.text().contains("super-secret-db-password-str"));
    assert!(!r1.text().contains("partial leak"));
    let j1 = r1.json();
    assert_eq!(j1["status"], 500);
    assert_eq!(j1["message"], "Internal Server Error");

    // 2. Same keep-alive TCP connection is reusable for a follow-up 200 request.
    let r2 = send_keep_alive_request(&mut stream, port, "GET", "/ok", None).await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.text(), "healthy");

    // 3. Owned String panic & non-string panic on the same keep-alive connection.
    let r3 = send_keep_alive_request(&mut stream, port, "GET", "/panic-string", None).await;
    assert_eq!(r3.status, 500);
    assert!(!r3.text().contains("super-secret-token-owned"));

    let r4 = send_keep_alive_request(&mut stream, port, "GET", "/panic-non-string", None).await;
    assert_eq!(r4.status, 500);
    assert_eq!(r4.json()["message"], "Internal Server Error");

    // 4. Lazy-payload POST request that reads body and panics still returns sanitized 500
    // and keeps the connection alive for a subsequent 200.
    let r5 = send_keep_alive_request(
        &mut stream,
        port,
        "POST",
        "/panic-lazy-body",
        Some(b"hello"),
    )
    .await;
    assert_eq!(r5.status, 500);
    assert!(!r5.text().contains("lazy-body-secret"));

    let r6 = send_keep_alive_request(&mut stream, port, "GET", "/ok", None).await;
    assert_eq!(r6.status, 200);
    assert_eq!(r6.text(), "healthy");

    // Verify internal structured error logs captured the real panic messages.
    let errs = logged_errors.lock().unwrap().clone();
    assert!(
        errs.iter().any(|(p, s, m)| p == "/panic-str"
            && *s == 500
            && m.contains("super-secret-db-password-str")),
        "expected structured error log for /panic-str, got: {errs:?}"
    );
    assert!(
        errs.iter().any(|(p, s, m)| p == "/panic-string"
            && *s == 500
            && m.contains("super-secret-token-owned")),
        "expected structured error log for /panic-string, got: {errs:?}"
    );
    assert!(
        errs.iter().any(|(p, s, m)| p == "/panic-non-string"
            && *s == 500
            && m.contains("non-string panic payload")),
        "expected structured error log for /panic-non-string, got: {errs:?}"
    );
    assert!(
        errs.iter().any(|(p, s, m)| p == "/panic-lazy-body"
            && *s == 500
            && m.contains("lazy-body-secret:hello")),
        "expected structured error log for /panic-lazy-body, got: {errs:?}"
    );

    // Verify request logs recorded every request including the 500s.
    let reqs = logged_requests.lock().unwrap().clone();
    assert!(reqs.contains(&("GET".to_owned(), "/panic-str".to_owned(), 500)));
    assert!(reqs.contains(&("GET".to_owned(), "/ok".to_owned(), 200)));
    assert!(reqs.contains(&("POST".to_owned(), "/panic-lazy-body".to_owned(), 500)));

    server.close().await;
}

#[tokio::test]
async fn problem_details_mode_redacts_panic_message() {
    let ctx = Context::new();
    let cfg = ServerConfig::new(0).with_error_format(ErrorFormat::ProblemDetails);
    let server = Server::start(&ctx, cfg).await.expect("start server");
    let port = server.port();

    server
        .get(
            &ctx,
            "/panic-problem",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    panic!("sensitive-problem-details-secret");
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let resp = send_keep_alive_request(&mut stream, port, "GET", "/panic-problem", None).await;
    assert_eq!(resp.status, 500);
    assert_eq!(
        resp.header("content-type").as_deref(),
        Some("application/problem+json")
    );
    assert!(!resp.text().contains("sensitive-problem-details-secret"));
    let body = resp.json();
    assert_eq!(body["status"], 500);
    assert_eq!(body["title"], "Internal Server Error");
    assert!(body.get("detail").is_none());

    server.close().await;
}

#[tokio::test]
async fn panics_across_all_dispatch_phases_trigger_error_hooks_events_and_logs() {
    let ctx = Context::new();
    let on_error_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let error_event_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let logged_errors: Arc<Mutex<Vec<(String, u16, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let logged_requests: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
    let on_response_statuses: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));

    let err_log_ref = Arc::clone(&logged_errors);
    let req_log_ref = Arc::clone(&logged_requests);
    let logger = ServerLogger::new(|_| {})
        .with_error_logger(move |entry| {
            err_log_ref.lock().unwrap().push((
                entry.path.clone(),
                entry.status,
                entry.message.clone(),
            ));
        })
        .with_request_logger(move |entry| {
            req_log_ref
                .lock()
                .unwrap()
                .push((entry.path.clone(), entry.status));
        });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    // Observe ServerErrorEvent without claiming so default handler still logs and formats 500.
    let ee_ref = Arc::clone(&error_event_paths);
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |payload, next| {
                let ee = Arc::clone(&ee_ref);
                Box::pin(async move {
                    ee.lock().unwrap().push(payload.req.path().to_owned());
                    next().await
                })
            },
            EventOptions::prepend(),
        )
        .unwrap();

    // 1. ServerRequestEvent middleware panic on /panic-middleware
    ctx.events()
        .on_cascade_async::<ServerRequestEvent, _>(
            move |payload, next| {
                Box::pin(async move {
                    if payload.req.path() == "/panic-middleware" {
                        panic!("middleware-boom");
                    }
                    next().await
                })
            },
            EventOptions::prepend(),
        )
        .unwrap();

    // 2. ServerRouteRequestEvent hook panic on /panic-route-request
    ctx.events()
        .on_cascade_async::<ServerRouteRequestEvent, _>(
            move |payload, next| {
                Box::pin(async move {
                    if payload.req.path() == "/panic-route-request" {
                        panic!("route-request-boom");
                    }
                    next().await
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    // 3. not_found handler panic
    server
        .set_not_found_handler(&ctx, |_req, _res| {
            Box::pin(async move {
                panic!("not-found-boom");
            })
        })
        .unwrap();

    // 4. method_not_allowed handler panic
    server
        .set_method_not_allowed_handler(&ctx, |_req, _res, _allowed| {
            Box::pin(async move {
                panic!("method-not-allowed-boom");
            })
        })
        .unwrap();

    let make_hooks = |panic_pre: bool, panic_on_send: bool| {
        let oe = Arc::clone(&on_error_paths);
        let or = Arc::clone(&on_response_statuses);
        let mut hooks = RouteHooks::new();
        if panic_pre {
            hooks = hooks.pre_handler(|_req, _res| {
                Box::pin(async move {
                    panic!("pre-handler-boom");
                })
            });
        }
        if panic_on_send {
            hooks = hooks.on_send(|_req, res| {
                Box::pin(async move {
                    res.set_header("x-on-send-partial", "dirty");
                    panic!("on-send-boom");
                })
            });
        }
        hooks
            .on_error(move |_err, req, _res| {
                let oe = Arc::clone(&oe);
                Box::pin(async move {
                    oe.lock().unwrap().push(req.path().to_owned());
                    // Leave unclaimed so ServerErrorEvent + default 500 handler also run.
                    Ok(())
                })
            })
            .on_response(move |info| {
                let or = Arc::clone(&or);
                Box::pin(async move {
                    or.lock().unwrap().push((info.path, info.status));
                })
            })
    };

    // Route for pre_handler panic
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/panic-pre-handler",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "unreachable"))) })
            }),
            RouteOptions::new(),
            make_hooks(true, false),
        )
        .unwrap();

    // Route for ServerRouteRequestEvent panic
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/panic-route-request",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "unreachable"))) })
            }),
            RouteOptions::new(),
            make_hooks(false, false),
        )
        .unwrap();

    // Route for on_send panic (also used for GET-only so POST hits method_not_allowed)
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/panic-on-send",
            Arc::new(|_req, _res, _next| {
                Box::pin(async {
                    Ok(Some(
                        HttpResponseData::text(200, "handler-body-before-on-send")
                            .with_header("x-handler-header", "should-reset"),
                    ))
                })
            }),
            RouteOptions::new(),
            make_hooks(false, true),
        )
        .unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let cases = [
        ("GET", "/panic-middleware", "middleware-boom"),
        ("GET", "/panic-pre-handler", "pre-handler-boom"),
        ("GET", "/panic-route-request", "route-request-boom"),
        ("GET", "/does-not-exist", "not-found-boom"),
        ("POST", "/panic-on-send", "method-not-allowed-boom"),
        ("GET", "/panic-on-send", "on-send-boom"),
    ];

    for (method, path, secret) in cases {
        let resp = send_keep_alive_request(&mut stream, port, method, path, None).await;
        assert_eq!(resp.status, 500, "expected 500 for {method} {path}");
        assert!(
            !resp.text().contains(secret),
            "raw panic message leaked for {method} {path}: {}",
            resp.text()
        );
        if path == "/panic-on-send" && method == "GET" {
            assert!(resp.header("x-on-send-partial").is_none());
            assert!(resp.header("x-handler-header").is_none());
            assert!(!resp.text().contains("handler-body-before-on-send"));
        }
    }

    // Route-scoped on_error hooks ran for matched routes.
    let oe = on_error_paths.lock().unwrap().clone();
    assert!(oe.contains(&"/panic-pre-handler".to_owned()));
    assert!(oe.contains(&"/panic-route-request".to_owned()));
    assert!(oe.contains(&"/panic-on-send".to_owned()));

    // ServerErrorEvent ran for all 6 panics.
    let ee = error_event_paths.lock().unwrap().clone();
    for (_, path, _) in cases {
        assert!(
            ee.contains(&path.to_owned()),
            "ServerErrorEvent missing for {path}: {ee:?}"
        );
    }

    // Structured error logging recorded all 6 panic messages.
    let errs = logged_errors.lock().unwrap().clone();
    for (_, path, secret) in cases {
        assert!(
            errs.iter()
                .any(|(p, s, m)| p == path && *s == 500 && m.contains(secret)),
            "structured error log missing for {path} ({secret}): {errs:?}"
        );
    }

    // Request logging recorded 500 for all 6 requests.
    let reqs = logged_requests.lock().unwrap().clone();
    for (_, path, _) in cases {
        assert!(
            reqs.contains(&(path.to_owned(), 500)),
            "request log missing for {path}: {reqs:?}"
        );
    }

    // on_response hooks ran with status 500 for matched routes.
    let or = on_response_statuses.lock().unwrap().clone();
    assert!(or.contains(&("/panic-pre-handler".to_owned(), 500)));
    assert!(or.contains(&("/panic-route-request".to_owned(), 500)));
    assert!(or.contains(&("/panic-on-send".to_owned(), 500)));

    server.close().await;
}

#[tokio::test]
async fn secondary_panics_in_on_error_and_server_error_event_fall_back_to_500() {
    let ctx = Context::new();
    let logged_errors: Arc<Mutex<Vec<(String, u16, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let err_log_ref = Arc::clone(&logged_errors);
    let logger = ServerLogger::new(|_| {}).with_error_logger(move |entry| {
        err_log_ref
            .lock()
            .unwrap()
            .push((entry.path.clone(), entry.status, entry.message.clone()));
    });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    // ServerErrorEvent panics for /panic-server-error-event
    ctx.events()
        .on_cascade_async::<ServerErrorEvent, _>(
            move |payload, next| {
                Box::pin(async move {
                    if payload.req.path() == "/panic-server-error-event" {
                        payload.res.set_status(200);
                        payload.res.text("partial-error-event");
                        panic!("secondary-server-error-event-boom");
                    }
                    next().await
                })
            },
            EventOptions::prepend(),
        )
        .unwrap();

    // Route whose on_error hook panics after mutating response
    let hooks = RouteHooks::new().on_error(|_err, _req, res| {
        Box::pin(async move {
            res.set_status(200);
            res.text("partial-on-error");
            panic!("secondary-on-error-boom");
        })
    });
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/panic-on-error",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    panic!("primary-handler-boom");
                })
            }),
            RouteOptions::new(),
            hooks,
        )
        .unwrap();

    // Route that panics and triggers the panicking ServerErrorEvent
    server
        .get(
            &ctx,
            "/panic-server-error-event",
            Arc::new(|_req, _res, _next| {
                Box::pin(async move {
                    panic!("primary-for-error-event-boom");
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .get(
            &ctx,
            "/ok",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "still-alive"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let r1 = send_keep_alive_request(&mut stream, port, "GET", "/panic-on-error", None).await;
    assert_eq!(r1.status, 500);
    assert!(!r1.text().contains("secondary-on-error-boom"));
    assert!(!r1.text().contains("partial-on-error"));
    assert_eq!(r1.json()["message"], "Internal Server Error");

    let r2 =
        send_keep_alive_request(&mut stream, port, "GET", "/panic-server-error-event", None).await;
    assert_eq!(r2.status, 500);
    assert!(!r2.text().contains("secondary-server-error-event-boom"));
    assert!(!r2.text().contains("partial-error-event"));
    assert_eq!(r2.json()["message"], "Internal Server Error");

    // Connection remained open and reusable after both secondary panics.
    let r3 = send_keep_alive_request(&mut stream, port, "GET", "/ok", None).await;
    assert_eq!(r3.status, 200);
    assert_eq!(r3.text(), "still-alive");

    let errs = logged_errors.lock().unwrap().clone();
    assert!(
        errs.iter().any(|(p, s, m)| p == "/panic-on-error"
            && *s == 500
            && m.contains("secondary-on-error-boom")),
        "expected logged secondary on_error panic, got: {errs:?}"
    );
    assert!(
        errs.iter().any(|(p, s, m)| {
            p == "/panic-server-error-event"
                && *s == 500
                && m.contains("secondary-server-error-event-boom")
        }),
        "expected logged secondary ServerErrorEvent panic, got: {errs:?}"
    );

    server.close().await;
}

#[tokio::test]
async fn live_ntex_on_response_panic_is_logged_without_dropping_response_or_remaining_hooks() {
    let ctx = Context::new();
    let logged_errors: Arc<Mutex<Vec<(String, u16, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let second_hook_ran: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));

    let err_log_ref = Arc::clone(&logged_errors);
    let logger = ServerLogger::new(|_| {}).with_error_logger(move |entry| {
        err_log_ref
            .lock()
            .unwrap()
            .push((entry.path.clone(), entry.status, entry.message.clone()));
    });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    let ran_ref = Arc::clone(&second_hook_ran);
    let hooks = RouteHooks::new()
        .on_response(|_info| {
            Box::pin(async move {
                panic!("on-response-first-hook-boom");
            })
        })
        .on_response(move |info| {
            let ran = Arc::clone(&ran_ref);
            Box::pin(async move {
                ran.lock().unwrap().push(info.status);
            })
        });

    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/on-response-panic",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "original-200-body"))) })
            }),
            RouteOptions::new(),
            hooks,
        )
        .unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let r1 = send_keep_alive_request(&mut stream, port, "GET", "/on-response-panic", None).await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text(), "original-200-body");

    // Second request on same keep-alive connection confirms socket wasn't dropped.
    let r2 = send_keep_alive_request(&mut stream, port, "GET", "/on-response-panic", None).await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.text(), "original-200-body");

    assert_eq!(*second_hook_ran.lock().unwrap(), vec![200, 200]);

    let errs = logged_errors.lock().unwrap().clone();
    assert!(
        errs.iter().any(|(p, s, m)| {
            p == "/on-response-panic" && *s == 200 && m.contains("on-response-first-hook-boom")
        }),
        "expected structured error log for on_response panic, got: {errs:?}"
    );

    server.close().await;
}

#[tokio::test]
async fn inject_isolates_handler_and_on_response_panics_consistently_with_ntex() {
    let ctx = Context::new();
    let logged_errors: Arc<Mutex<Vec<(String, u16, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let logged_requests: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
    let second_on_response_ran: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));

    let err_log_ref = Arc::clone(&logged_errors);
    let req_log_ref = Arc::clone(&logged_requests);
    let logger = ServerLogger::new(|_| {})
        .with_error_logger(move |entry| {
            err_log_ref.lock().unwrap().push((
                entry.path.clone(),
                entry.status,
                entry.message.clone(),
            ));
        })
        .with_request_logger(move |entry| {
            req_log_ref
                .lock()
                .unwrap()
                .push((entry.path.clone(), entry.status));
        });
    ctx.provide_named("std:logger", Arc::new(logger)).unwrap();

    let server = Server::new_in_memory(&ctx, ServerConfig::default()).expect("in-memory server");

    let ran_ref1 = Arc::clone(&second_on_response_ran);
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/inject-handler-panic",
            Arc::new(|_req, res, _next| {
                Box::pin(async move {
                    res.set_header("x-dirty", "1");
                    panic!("inject-secret-panic");
                })
            }),
            RouteOptions::new(),
            RouteHooks::new().on_response(move |info| {
                let ran = Arc::clone(&ran_ref1);
                Box::pin(async move {
                    ran.lock().unwrap().push((info.path, info.status));
                })
            }),
        )
        .unwrap();

    let ran_ref2 = Arc::clone(&second_on_response_ran);
    server
        .register_http_with_hooks(
            &ctx,
            "get",
            "/inject-on-response-panic",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "inject-ok"))) })
            }),
            RouteOptions::new(),
            RouteHooks::new()
                .on_response(|_info| {
                    Box::pin(async move {
                        panic!("inject-on-response-boom");
                    })
                })
                .on_response(move |info| {
                    let ran = Arc::clone(&ran_ref2);
                    Box::pin(async move {
                        ran.lock().unwrap().push((info.path, info.status));
                    })
                }),
        )
        .unwrap();

    // 1. Panicking handler returns 500 InjectResponse with sanitized body.
    let r1 = server
        .inject(InjectRequest::get("/inject-handler-panic"))
        .await;
    assert_eq!(r1.status(), 500);
    assert!(r1.header("x-dirty").is_none());
    assert!(!r1.text().contains("inject-secret-panic"));
    let j1: sonic_rs::Value = sonic_rs::from_slice(r1.body()).expect("valid json");
    assert_eq!(j1["status"], 500);
    assert_eq!(j1["message"], "Internal Server Error");

    // 2. Panicking on_response hook is logged while returning original 200 and running remaining hooks.
    let r2 = server
        .inject(InjectRequest::get("/inject-on-response-panic"))
        .await;
    assert_eq!(r2.status(), 200);
    assert_eq!(r2.text(), "inject-ok");

    let ran = second_on_response_ran.lock().unwrap().clone();
    assert!(ran.contains(&("/inject-handler-panic".to_owned(), 500)));
    assert!(ran.contains(&("/inject-on-response-panic".to_owned(), 200)));

    let errs = logged_errors.lock().unwrap().clone();
    assert!(errs.iter().any(|(p, s, m)| {
        p == "/inject-handler-panic" && *s == 500 && m.contains("inject-secret-panic")
    }));
    assert!(errs.iter().any(|(p, s, m)| {
        p == "/inject-on-response-panic" && *s == 200 && m.contains("inject-on-response-boom")
    }));

    let reqs = logged_requests.lock().unwrap().clone();
    assert!(reqs.contains(&("/inject-handler-panic".to_owned(), 500)));
    assert!(reqs.contains(&("/inject-on-response-panic".to_owned(), 200)));
}
