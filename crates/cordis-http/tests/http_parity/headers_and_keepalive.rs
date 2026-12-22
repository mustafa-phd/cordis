use cordis_core::Context;
use cordis_http::{HeaderPatch, Http, HttpConfig, HttpErrorCode, RequestConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::harness::spawn_http_server;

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

    // Round-trip through HeaderPatch preserves all multi-value entries
    let mut rt_patch = HeaderPatch::new();
    for (k, v) in merged.iter() {
        rt_patch = rt_patch.append(k, v);
    }
    let roundtrip = merge_headers([&rt_patch]);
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
        .get(format!("http://127.0.0.1:{}/close-default", addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        echoed1.to_ascii_lowercase().contains("connection: close"),
        "expected Connection: close when keep_alive=Some(false), got:\n{echoed1}"
    );

    // Explicit Connection: keep-alive header is not overridden with Connection: close.
    let echoed2 = http
        .get(format!("http://127.0.0.1:{}/explicit-conn", addr.port()))
        .header("Connection", "keep-alive")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !echoed2.to_ascii_lowercase().contains("connection: close"),
        "expected explicit Connection header not to be overridden with close, got:\n{echoed2}"
    );

    server.await.unwrap();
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
        .head("/ok")
        .send_decoded()
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(ok_headers.get("x-head-status"), Some("ok"));

    // 4xx fails with StatusError by default.
    let err_404 = http.head("/missing").send_decoded().await.unwrap_err();
    assert_eq!(err_404.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err_404.status(), Some(404));

    // 5xx fails with StatusError by default.
    let err_500 = http.head("/boom").send_decoded().await.unwrap_err();
    assert_eq!(err_500.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err_500.status(), Some(500));

    // Custom validate_status override allows 4xx and 5xx and returns headers.
    let headers_404 = http
        .head("/missing")
        .validate_status(|s| s == 404)
        .send_decoded()
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(headers_404.get("x-head-status"), Some("missing"));

    let headers_500 = http
        .head("/boom")
        .validate_status(|s| s == 500)
        .send_decoded()
        .await
        .unwrap()
        .into_headers()
        .unwrap();
    assert_eq!(headers_500.get("x-head-status"), Some("boom"));

    server.abort();
}

async fn read_http_head(sock: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn extract_host_header(raw_head: &str) -> Option<String> {
    raw_head.split("\r\n").skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("host") {
            Some(value.trim().to_owned())
        } else {
            None
        }
    })
}

#[tokio::test]
async fn cross_origin_redirect_strips_caller_host_on_direct_path() {
    let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_host = format!("127.0.0.1:{target_port}");

    let origin_server = tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let head = read_http_head(&mut sock).await;
        let seen_host = extract_host_header(&head);
        let resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        seen_host
    });

    let target_server = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        let head = read_http_head(&mut sock).await;
        let seen_host = extract_host_header(&head);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            head.len(),
            head
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        seen_host
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Mixed-case Host header name is normalized and stripped on cross-origin redirect.
    let resp = http
        .request(
            &format!("http://127.0.0.1:{origin_port}/start"),
            RequestConfig::new().header("HoSt", "spoofed.direct.test"),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    let _ = resp.text().await.unwrap();

    assert_eq!(
        origin_server.await.unwrap().as_deref(),
        Some("spoofed.direct.test")
    );
    assert_eq!(
        target_server.await.unwrap().as_deref(),
        Some(target_host.as_str())
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn cross_origin_redirect_strips_caller_host_on_cascade_path() {
    use cordis_http::HttpFetchEvent;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_host = format!("127.0.0.1:{target_port}");

    let origin_server = tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let head = read_http_head(&mut sock).await;
        let seen_host = extract_host_header(&head);
        let resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/cascade-final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        seen_host
    });

    let target_server = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        let head = read_http_head(&mut sock).await;
        let seen_host = extract_host_header(&head);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            head.len(),
            head
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        seen_host
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Register a passthrough `HttpFetchEvent` listener so the request enters the cascade loop.
    let cascade_hits = Arc::new(AtomicUsize::new(0));
    let cascade_hits_clone = Arc::clone(&cascade_hits);
    let _hook = ctx
        .events()
        .on_cascade_async::<HttpFetchEvent, _>(
            move |_payload, next| {
                let hits = Arc::clone(&cascade_hits_clone);
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    next().await
                })
            },
            cordis_core::EventOptions::default(),
        )
        .unwrap();

    let resp = http
        .request(
            &format!("http://127.0.0.1:{origin_port}/cascade-start"),
            RequestConfig::new().header("Host", "spoofed.cascade.test"),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    let _ = resp.text().await.unwrap();

    assert_eq!(cascade_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        origin_server.await.unwrap().as_deref(),
        Some("spoofed.cascade.test")
    );
    assert_eq!(
        target_server.await.unwrap().as_deref(),
        Some(target_host.as_str())
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn multi_hop_cross_origin_redirect_chain_does_not_reintroduce_original_host() {
    let hop1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop1_port = hop1_listener.local_addr().unwrap().port();
    let hop2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop2_port = hop2_listener.local_addr().unwrap().port();
    let hop3_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop3_port = hop3_listener.local_addr().unwrap().port();
    let hop2_host = format!("127.0.0.1:{hop2_port}");
    let hop3_host = format!("127.0.0.1:{hop3_port}");

    let hop1_server = tokio::spawn(async move {
        let (mut sock, _) = hop1_listener.accept().await.unwrap();
        let head = read_http_head(&mut sock).await;
        let seen_host = extract_host_header(&head);
        let resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{hop2_port}/hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        seen_host
    });

    let hop2_server = tokio::spawn(async move {
        let (mut sock, _) = hop2_listener.accept().await.unwrap();
        let head = read_http_head(&mut sock).await;
        let seen_host = extract_host_header(&head);
        let resp = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{hop3_port}/hop3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        seen_host
    });

    let hop3_server = tokio::spawn(async move {
        let (mut sock, _) = hop3_listener.accept().await.unwrap();
        let head = read_http_head(&mut sock).await;
        let seen_host = extract_host_header(&head);
        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        sock.write_all(resp.as_bytes()).await.unwrap();
        seen_host
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    let resp = http
        .request(
            &format!("http://127.0.0.1:{hop1_port}/hop1"),
            RequestConfig::new().header("hOsT", "initial.multihop.test"),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    assert_eq!(
        hop1_server.await.unwrap().as_deref(),
        Some("initial.multihop.test")
    );
    assert_eq!(
        hop2_server.await.unwrap().as_deref(),
        Some(hop2_host.as_str())
    );
    assert_eq!(
        hop3_server.await.unwrap().as_deref(),
        Some(hop3_host.as_str())
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn same_origin_redirect_and_manual_mode_preserve_caller_host() {
    use cordis_http::RedirectMode;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        // Request 1: same-origin redirect hop 0 (/start -> /dest)
        let (mut sock1, _) = listener.accept().await.unwrap();
        let head1 = read_http_head(&mut sock1).await;
        let host1 = extract_host_header(&head1);
        let resp1 = "HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        sock1.write_all(resp1.as_bytes()).await.unwrap();

        // Request 2: same-origin redirect destination (/dest)
        let (mut sock2, _) = listener.accept().await.unwrap();
        let head2 = read_http_head(&mut sock2).await;
        let host2 = extract_host_header(&head2);
        let resp2 = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone";
        sock2.write_all(resp2.as_bytes()).await.unwrap();

        // Request 3: RedirectMode::Manual request returning cross-origin 302
        let (mut sock3, _) = listener.accept().await.unwrap();
        let head3 = read_http_head(&mut sock3).await;
        let host3 = extract_host_header(&head3);
        let resp3 = "HTTP/1.1 302 Found\r\nLocation: http://other.example.test/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        sock3.write_all(resp3.as_bytes()).await.unwrap();

        (host1, host2, host3)
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Same-origin redirect preserves caller-supplied Host on both hops.
    let resp = http
        .request(
            &format!("http://127.0.0.1:{port}/start"),
            RequestConfig::new().header("Host", "vhost.same-origin.test"),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "done");

    // RedirectMode::Manual preserves caller-supplied Host and returns the 302 directly.
    let manual_resp = http
        .request(
            &format!("http://127.0.0.1:{port}/manual"),
            RequestConfig::new()
                .header("Host", "vhost.manual.test")
                .redirect(RedirectMode::Manual),
        )
        .await
        .unwrap();
    assert_eq!(manual_resp.status, 302);
    manual_resp.cancel();

    let (host1, host2, host3) = server.await.unwrap();
    assert_eq!(host1.as_deref(), Some("vhost.same-origin.test"));
    assert_eq!(host2.as_deref(), Some("vhost.same-origin.test"));
    assert_eq!(host3.as_deref(), Some("vhost.manual.test"));

    ctx.fiber().dispose().await.unwrap();
}
