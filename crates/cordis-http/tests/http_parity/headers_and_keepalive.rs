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
