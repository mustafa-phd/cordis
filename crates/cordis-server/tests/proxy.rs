#![cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::Context;
use cordis_http::{
    HeaderPatch, Http, HttpConfig, HttpIntercept, RedirectMode, RequestBody, RequestConfig,
    WsMessage,
};
use cordis_server::proxy::{Policy, ProxyConfig, ProxyHandle, register};
use cordis_server::{
    BodyLimit, HttpMiddleware, HttpResponseData, RouteOptions, Server, ServerConfig,
    ServerIntercept, WsHandler,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn raw_request(
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if let Some(b) = body {
        stream.write_all(b).await.unwrap();
    }
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf);
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    RawHttpResponse {
        status,
        headers,
        body: resp_body.to_owned(),
    }
}

async fn raw_upgrade(port: u16, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(500), stream.read_to_end(&mut buf)).await;
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body.to_owned())
}

async fn send_chunked_post(port: u16, path: &str, chunks: &[&str]) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    for chunk in chunks {
        let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
        if stream.write_all(frame.as_bytes()).await.is_err() {
            break;
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let raw = String::from_utf8_lossy(&buf);
    let (h, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = h
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    RawHttpResponse {
        status,
        headers: Vec::new(),
        body: b.to_owned(),
    }
}

struct TestEnv {
    upstream_ctx: Context,
    upstream: Server,
    proxy_ctx: Context,
    proxy: Server,
    client: Http,
    handle: ProxyHandle,
}

impl TestEnv {
    async fn new() -> Self {
        let upstream_ctx = Context::new();
        let upstream = Server::start(&upstream_ctx, ServerConfig::new(0))
            .await
            .unwrap();

        let proxy_ctx = Context::new();
        let proxy = Server::start(&proxy_ctx, ServerConfig::new(0))
            .await
            .unwrap();
        let client = Http::register(&proxy_ctx, HttpConfig::default()).unwrap();
        let handle = register(
            &proxy_ctx,
            ProxyConfig::new(format!("{}/", upstream.public_url())),
        )
        .unwrap();

        Self {
            upstream_ctx,
            upstream,
            proxy_ctx,
            proxy,
            client,
            handle,
        }
    }

    async fn dispose(self) {
        self.proxy_ctx.fiber().dispose().await.unwrap();
        self.upstream_ctx.fiber().dispose().await.unwrap();
    }
}

async fn setup_scoped_proxy(
    target: impl Into<String>,
    configure: impl FnOnce(ProxyConfig) -> ProxyConfig,
) -> (Context, Server, Http, ProxyHandle) {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let cfg = configure(ProxyConfig::new(target));
    let handle = register(&ctx, cfg).unwrap();
    (ctx, server, http, handle)
}

#[tokio::test]
async fn proxy_01_live_update_keeps_existing_ws_and_uses_new_target_for_fresh_ws() {
    let env = TestEnv::new().await;
    let ws_echo_path: WsHandler = Arc::new(|req, accept| {
        Box::pin(async move {
            let path = req.path().to_owned();
            let ws = accept().await?;
            let ws_send = ws.clone();
            ws.on_message(move |_| {
                ws_send.send_text(path.clone());
            });
            Ok(None)
        })
    });
    env.upstream
        .ws(
            &env.upstream_ctx,
            "{/*path}",
            Some(ws_echo_path),
            RouteOptions::new(),
        )
        .unwrap();

    let ws_url = format!("{}/echo", env.proxy.public_url().replacen("http", "ws", 1));
    let existing = env.client.ws(&ws_url, None).unwrap();
    existing.send(WsMessage::Text("path".to_owned())).unwrap();
    assert_eq!(
        existing.recv().await.unwrap().unwrap(),
        WsMessage::Text("/echo".to_owned())
    );

    env.handle
        .update(ProxyConfig::new(format!(
            "{}/api/",
            env.upstream.public_url()
        )))
        .unwrap();

    // Existing WS still hits `/echo`
    existing.send(WsMessage::Text("path".to_owned())).unwrap();
    assert_eq!(
        existing.recv().await.unwrap().unwrap(),
        WsMessage::Text("/echo".to_owned())
    );
    existing.close(1000, "");

    // Fresh WS hits `/api/echo`
    let fresh = env.client.ws(&ws_url, None).unwrap();
    fresh.send(WsMessage::Text("path".to_owned())).unwrap();
    assert_eq!(
        fresh.recv().await.unwrap().unwrap(),
        WsMessage::Text("/api/echo".to_owned())
    );
    fresh.close(1000, "");

    env.dispose().await;
}

#[tokio::test]
async fn proxy_02_single_policy_for_http_request_and_its_response() {
    let env = TestEnv::new().await;
    let handle = Arc::new(env.handle);
    let handle_for_route = Arc::clone(&handle);
    let upstream_url = env.upstream.public_url();

    let h1: HttpMiddleware = Arc::new(move |_req, _res, _next| {
        let handle = Arc::clone(&handle_for_route);
        let upstream_url = upstream_url.clone();
        Box::pin(async move {
            handle
                .update(
                    ProxyConfig::new(format!("{upstream_url}/api/"))
                        .with_isolate_origin(true)
                        .with_request_header("authorization", "x-auth"),
                )
                .unwrap();
            Ok(Some(
                HttpResponseData::empty(200).with_header("set-cookie", "a=1"),
            ))
        })
    });
    env.upstream
        .get(&env.upstream_ctx, "/headers", h1, RouteOptions::new())
        .unwrap();

    let h2: HttpMiddleware = Arc::new(|req, _res, _next| {
        Box::pin(async move {
            let auth = req.header("authorization").unwrap_or_default();
            Ok(Some(
                HttpResponseData::text(200, auth).with_header("set-cookie", "a=1"),
            ))
        })
    });
    env.upstream
        .get(&env.upstream_ctx, "/api/headers", h2, RouteOptions::new())
        .unwrap();

    let url = format!("{}/headers", env.proxy.public_url());
    let initial = env
        .client
        .request(&url, RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(initial.headers.get("set-cookie"), Some("a=1"));

    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg.config.headers.set("x-auth", "api");
    let updated = env.client.request(&url, cfg).await.unwrap();
    assert_eq!(updated.headers.get("set-cookie"), None);
    assert_eq!(updated.text().await.unwrap(), "api");

    env.proxy_ctx.fiber().dispose().await.unwrap();
    env.upstream_ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_03_forwards_ws_messages_in_order_with_frame_types() {
    let env = TestEnv::new().await;
    let ws_handler: WsHandler = Arc::new(|_req, accept| {
        Box::pin(async move {
            let ws = accept().await?;
            let ws_send = ws.clone();
            ws.on_message(move |msg| {
                ws_send.send(msg);
                ws_send.send_text("end");
            });
            Ok(None)
        })
    });
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/echo",
            Some(ws_handler),
            RouteOptions::new(),
        )
        .unwrap();

    let ws_url = format!("{}/echo", env.proxy.public_url().replacen("http", "ws", 1));
    let ws = env.client.ws(&ws_url, None).unwrap();
    let payload = vec![0x00, 0xff, 0x80];
    ws.send(WsMessage::Binary(payload.clone())).unwrap();
    let m1 = ws.recv().await.unwrap().unwrap();
    let m2 = ws.recv().await.unwrap().unwrap();
    assert_eq!(m1, WsMessage::Binary(payload));
    assert_eq!(m2, WsMessage::Text("end".to_owned()));
    ws.close(1000, "");

    env.dispose().await;
}

#[tokio::test]
async fn proxy_04_get_simple() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/hello",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "world"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    let res = env
        .client
        .request(
            &format!("{}/hello", env.proxy.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "world");
    env.dispose().await;
}

#[tokio::test]
async fn proxy_05_get_nested_paths() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/api/users/:id",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let id = req.params().get("id").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, id)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let res = env
        .client
        .request(
            &format!("{}/api/users/42", env.proxy.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "42");
    env.dispose().await;
}

#[tokio::test]
async fn proxy_06_get_query_string() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/search",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let q = req.query_get("q").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, q)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let res = env
        .client
        .request(
            &format!("{}/search?q=hello", env.proxy.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "hello");
    env.dispose().await;
}

#[tokio::test]
async fn proxy_07_get_root_path() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "root"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    let res = env
        .client
        .request(
            &format!("{}/", env.proxy.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "root");
    env.dispose().await;
}

#[tokio::test]
async fn proxy_08_post_body() {
    let env = TestEnv::new().await;
    env.upstream
        .post(
            &env.upstream_ctx,
            "/echo",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let text = req.text().await?;
                    Ok(Some(HttpResponseData::text(200, text)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut cfg = RequestConfig::new();
    cfg.method = Some("POST".to_owned());
    cfg.body = RequestBody::text("hello proxy");
    let res = env
        .client
        .request(&format!("{}/echo", env.proxy.public_url()), cfg)
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "hello proxy");
    env.dispose().await;
}

#[tokio::test]
async fn proxy_09_post_json_body() {
    let env = TestEnv::new().await;
    env.upstream
        .post(
            &env.upstream_ctx,
            "/json",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let val = req.json_value().await?;
                    Ok(Some(HttpResponseData::json(200, &val)?))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut cfg = RequestConfig::new();
    cfg.method = Some("POST".to_owned());
    cfg.body = RequestBody::json(&serde_json::json!({ "foo": "bar" })).unwrap();
    let res = env
        .client
        .request(&format!("{}/json", env.proxy.public_url()), cfg)
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(
        res.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({ "foo": "bar" })
    );
    env.dispose().await;
}

#[tokio::test]
async fn proxy_10_forwards_upstream_status_codes() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/not-found",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    Ok(Some(
                        HttpResponseData::empty(404).with_status_text("Not Found"),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let res = env
        .client
        .request(
            &format!("{}/not-found", env.proxy.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 404);
    env.dispose().await;
}

async fn spawn_raw_upstream(
    response_headers: &'static [(&'static str, &'static str)],
    echo_request_headers: bool,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let body = if echo_request_headers {
                let raw = String::from_utf8_lossy(&buf);
                let mut map = BTreeMap::new();
                for line in raw.split("\r\n").skip(1) {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                serde_json::to_string(&map).unwrap()
            } else {
                "ok".to_owned()
            };
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
                if echo_request_headers {
                    "application/json"
                } else {
                    "text/plain"
                },
                body.len()
            );
            for (k, v) in response_headers {
                resp.push_str(k);
                resp.push_str(": ");
                resp.push_str(v);
                resp.push_str("\r\n");
            }
            resp.push_str("\r\n");
            resp.push_str(&body);
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (port, handle)
}

#[tokio::test]
async fn proxy_11_response_headers_and_connection_options() {
    let (raw_port, raw_handle) = spawn_raw_upstream(
        &[
            ("Connection", "keep-alive, X-Upstream-Only"),
            ("X-Upstream-Only", "local"),
            ("Proxy-Authenticate", "Basic realm=\"proxy\""),
            ("WWW-Authenticate", "Basic realm=\"upstream\""),
        ],
        false,
    )
    .await;
    let env = TestEnv::new().await;
    env.handle
        .update(ProxyConfig::new(format!("http://127.0.0.1:{raw_port}/")))
        .unwrap();

    let res = env
        .client
        .request(
            &format!("{}/headers", env.proxy.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.headers.get("x-upstream-only"), None);
    assert_eq!(res.headers.get("proxy-authenticate"), None);
    assert_eq!(
        res.headers.get("www-authenticate"),
        Some("Basic realm=\"upstream\"")
    );
    raw_handle.abort();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_12_ignores_empty_connection_tokens() {
    let (raw_port, raw_handle) = spawn_raw_upstream(
        &[
            ("Connection", "keep-alive, , X-Upstream-Only , "),
            ("X-Upstream-Only", "local"),
            ("X-End-To-End", "preserved"),
        ],
        true,
    )
    .await;
    let env = TestEnv::new().await;
    env.handle
        .update(ProxyConfig::new(format!("http://127.0.0.1:{raw_port}/")))
        .unwrap();

    let res = raw_request(
        env.proxy.port(),
        "GET",
        "/empty-connection-tokens",
        &[
            ("Connection", "keep-alive, , X-Client-Local , "),
            ("X-Client-Local", "local"),
            ("X-Client-End-To-End", "forwarded"),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, 200);
    let forwarded: BTreeMap<String, String> = serde_json::from_str(&res.body).unwrap();
    assert_eq!(
        forwarded.get("x-client-end-to-end").map(String::as_str),
        Some("forwarded")
    );
    assert!(!forwarded.contains_key("x-client-local"));
    assert_eq!(res.header("x-upstream-only"), None);
    assert_eq!(res.header("x-end-to-end"), Some("preserved"));
    raw_handle.abort();
    env.dispose().await;
}

#[test]
fn proxy_13_target_validation_accepts_and_rejects() {
    for target in [
        "",
        "http:",
        "HTTPS:",
        "https://example.com/",
        "https://example.com/api/v1/",
    ] {
        assert!(ProxyConfig::new(target).validate().is_ok());
    }
    for target in [
        "https://example.com",
        "https://example.com/api/v1",
        "https://example.com/?key=value",
        "https://example.com/#fragment",
        "https:///",
        "file:",
        "file:///",
    ] {
        assert!(ProxyConfig::new(target).validate().is_err());
    }
}

#[tokio::test]
async fn proxy_14_forwards_to_url_followed_by_path() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.url()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy(format!("{}/api/v1/", env.upstream.public_url()), |c| c).await;

    let r1 = scoped_http
        .request(
            &format!("{}/users?key=value", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text().await.unwrap(), "/api/v1/users?key=value");

    let r2 = scoped_http
        .request(
            &format!("{}/v10/secret", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(r2.text().await.unwrap(), "/api/v1/v10/secret");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_15_forwards_encoded_separator_staying_under_url() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.path()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy(format!("{}/api/v1/", env.upstream.public_url()), |c| c).await;

    let res = scoped_http
        .request(
            &format!("{}/group%2Fproject/..%2Fother", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(
        res.text().await.unwrap(),
        "/api/v1/group%2Fproject/..%2Fother"
    );

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_16_forwards_to_url_with_encoded_separator() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.path()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) = setup_scoped_proxy(
        format!("{}/group%2Fproject/", env.upstream.public_url()),
        |c| c,
    )
    .await;

    let res = scoped_http
        .request(
            &format!("{}/items", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "/group%2Fproject/items");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_17_rejects_encoded_separator_escaping_url_with_encoded_separator() {
    let env = TestEnv::new().await;
    let reached = Arc::new(AtomicBool::new(false));
    let reached_cb = Arc::clone(&reached);
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(move |req, _, _| {
                let reached = Arc::clone(&reached_cb);
                Box::pin(async move {
                    reached.store(true, Ordering::SeqCst);
                    Ok(Some(HttpResponseData::text(200, req.path())))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) = setup_scoped_proxy(
        format!("{}/group%2Fproject/", env.upstream.public_url()),
        |c| c,
    )
    .await;

    let res = scoped_http
        .request(
            &format!("{}/..%2Fother", scoped_srv.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 400);
    assert!(!reached.load(Ordering::SeqCst));

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_18_forwards_path_under_route_prefix() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.url()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let scoped_ctx = Context::new();
    let scoped_srv = Server::start(&scoped_ctx, ServerConfig::new(0))
        .await
        .unwrap();
    let scoped_http = Http::register(&scoped_ctx, HttpConfig::default()).unwrap();
    let mounted = scoped_ctx.intercept::<Server>(ServerIntercept::with_path("/proxy"));
    let _h = register(
        &mounted,
        ProxyConfig::new(format!("{}/api/", env.upstream.public_url())),
    )
    .unwrap();

    let mounted_url = scoped_srv.public_url_for(&mounted);
    let r1 = scoped_http
        .request(
            &format!("{mounted_url}/users?key=value"),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(r1.text().await.unwrap(), "/api/users?key=value");

    let r2 = scoped_http
        .request(&mounted_url, RequestConfig::new())
        .await
        .unwrap();
    assert_eq!(r2.text().await.unwrap(), "/api/");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_19_forwards_path_without_decoding() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(|req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, req.path()))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let res = env
        .client
        .request(
            &format!("{}/a%3Fb%23c+d", env.proxy.public_url()),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "/a%3Fb%23c+d");
    env.dispose().await;
}

#[tokio::test]
async fn proxy_20_rejects_traversal_and_encoded_separators_out_of_url() {
    let env = TestEnv::new().await;
    let reached = Arc::new(AtomicBool::new(false));
    let reached_cb = Arc::clone(&reached);
    env.upstream
        .get(
            &env.upstream_ctx,
            "{/*path}",
            Arc::new(move |req, _, _| {
                let reached = Arc::clone(&reached_cb);
                Box::pin(async move {
                    reached.store(true, Ordering::SeqCst);
                    Ok(Some(HttpResponseData::text(200, req.path())))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, _http, _h) =
        setup_scoped_proxy(format!("{}/api/v1/", env.upstream.public_url()), |c| c).await;

    for bad_path in [
        "/%2E%2e/secret",
        "/..%2Fsecret",
        "/..%5csecret",
        "/a%2Fb%2Fc/../..%2F..%2Fsecret",
    ] {
        let res = raw_request(scoped_srv.port(), "GET", bad_path, &[], None).await;
        assert_eq!(res.status, 400, "path {bad_path} should be 400");
        assert!(!reached.load(Ordering::SeqCst));
    }

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_21_forwards_to_scheme_followed_by_path() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/hello",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let v = req.query_get("key").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, v)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy("http:", |c| c.with_allow_private_targets(true)).await;
    let authority = env.upstream.public_url();
    let authority_without_scheme = authority.strip_prefix("http://").unwrap();
    let res = scoped_http
        .request(
            &format!(
                "{}/{authority_without_scheme}/hello?key=value",
                scoped_srv.public_url()
            ),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "value");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_22_forwards_to_url_in_path_for_empty_target() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/hello",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let v = req.query_get("key").unwrap_or("").to_owned();
                    Ok(Some(HttpResponseData::text(200, v)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy("", |c| c.with_allow_private_targets(true)).await;
    let res = scoped_http
        .request(
            &format!(
                "{}/{}/hello?key=value",
                scoped_srv.public_url(),
                env.upstream.public_url()
            ),
            RequestConfig::new(),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "value");

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_23_rejects_non_http_urls_for_empty_target() {
    let (scoped_ctx, scoped_srv, scoped_http, _h) = setup_scoped_proxy("", |c| c).await;
    for bad in ["file:///etc/hosts", "data:,secret", "not-a-url"] {
        let res = scoped_http
            .request(
                &format!("{}/{bad}", scoped_srv.public_url()),
                RequestConfig::new(),
            )
            .await
            .unwrap();
        assert_eq!(res.status, 400, "expected 400 for {bad}");
    }
    scoped_ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_24_forwards_ws_to_http_and_ws_url_for_empty_target() {
    let env = TestEnv::new().await;
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/echo",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_send = ws.clone();
                    ws.on_message(move |msg| ws_send.send(msg));
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) =
        setup_scoped_proxy("", |c| c.with_allow_private_targets(true)).await;
    let base = scoped_srv.public_url().replacen("http", "ws", 1);

    for target_url in [
        env.upstream.public_url(),
        env.upstream.public_url().replacen("http", "ws", 1),
    ] {
        let ws = scoped_http
            .ws(&format!("{base}/{target_url}/echo"), None)
            .unwrap();
        ws.send(WsMessage::Text("hello".to_owned())).unwrap();
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            WsMessage::Text("hello".to_owned())
        );
        ws.close(1000, "");
    }

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_25_isolate_origin_and_default_origin_sharing() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/hello",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let cookie = req.header("cookie").unwrap_or_default();
                    Ok(Some(
                        HttpResponseData::text(200, cookie)
                            .with_header("set-cookie", "a=1")
                            .with_header("clear-site-data", "\"cookies\""),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Isolated
    let (iso_ctx, iso_srv, iso_http, _h1) =
        setup_scoped_proxy(format!("{}/", env.upstream.public_url()), |c| {
            c.with_isolate_origin(true)
        })
        .await;
    let mut cfg = RequestConfig::new();
    cfg.config.headers = cfg.config.headers.set("cookie", "session=1");
    let iso_res = iso_http
        .request(&format!("{}/hello", iso_srv.public_url()), cfg)
        .await
        .unwrap();
    assert_eq!(iso_res.headers.get("set-cookie"), None);
    assert_eq!(iso_res.headers.get("clear-site-data"), None);
    assert_eq!(
        iso_res.headers.get("content-security-policy"),
        Some("sandbox")
    );
    assert_eq!(
        iso_res.headers.get("x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(iso_res.text().await.unwrap(), "");
    iso_ctx.fiber().dispose().await.unwrap();

    // Shared (default)
    let mut cfg2 = RequestConfig::new();
    cfg2.config.headers = cfg2.config.headers.set("cookie", "session=1");
    let shared_res = env
        .client
        .request(&format!("{}/hello", env.proxy.public_url()), cfg2)
        .await
        .unwrap();
    assert_eq!(shared_res.headers.get("set-cookie"), Some("a=1"));
    assert_eq!(
        shared_res.headers.get("clear-site-data"),
        Some("\"cookies\"")
    );
    assert_eq!(shared_res.headers.get("content-security-policy"), None);
    assert_eq!(shared_res.text().await.unwrap(), "session=1");

    env.dispose().await;
}

#[tokio::test]
async fn proxy_26_request_headers_explicit_sources_and_rejection_at_load_time() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/headers",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let map: BTreeMap<String, String> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();
                    Ok(Some(HttpResponseData::json(200, &map)?))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (scoped_ctx, scoped_srv, scoped_http, _h) = setup_scoped_proxy("", |c| {
        c.with_isolate_origin(true)
            .with_allow_private_targets(true)
            .with_request_header("Authorization", "X-Upstream-Auth")
            .with_request_header("cookie", "x-upstream-cookie")
    })
    .await;

    let url = format!(
        "{}/{}/headers",
        scoped_srv.public_url(),
        env.upstream.public_url()
    );
    let mut cfg_explicit = RequestConfig::new();
    cfg_explicit.config.headers = HeaderPatch::new()
        .set("authorization", "site")
        .set("cookie", "site=1")
        .set("x-other", "ok")
        .set("x-upstream-auth", "api")
        .set("X-Upstream-Cookie", "api=1");
    let explicit: BTreeMap<String, String> = scoped_http
        .request(&url, cfg_explicit)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        explicit.get("authorization").map(String::as_str),
        Some("api")
    );
    assert_eq!(explicit.get("cookie").map(String::as_str), Some("api=1"));
    assert_eq!(explicit.get("x-other").map(String::as_str), Some("ok"));
    assert!(!explicit.contains_key("x-upstream-auth"));
    assert!(!explicit.contains_key("x-upstream-cookie"));

    let mut cfg_implicit = RequestConfig::new();
    cfg_implicit.config.headers = HeaderPatch::new()
        .set("authorization", "site")
        .set("cookie", "site=1")
        .set("x-other", "ok");
    let implicit: BTreeMap<String, String> = scoped_http
        .request(&url, cfg_implicit)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!implicit.contains_key("authorization"));
    assert!(!implicit.contains_key("cookie"));

    // Load-time rejections
    for (name, source, iso, expected_substr) in [
        (
            "Proxy-Authorization",
            "X-Explicit",
            false,
            "proxy-authorization",
        ),
        (
            "X-Explicit",
            "Proxy-Authorization",
            false,
            "proxy-authorization",
        ),
        ("X-Explicit", "Cookie", true, "cookie"),
    ] {
        let err = Policy::new(
            &ProxyConfig::new("")
                .with_isolate_origin(iso)
                .with_request_header(name, source),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains(expected_substr),
            "unexpected error: {err}"
        );
    }

    scoped_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_27_keeps_proxy_credentials_and_connection_fields_on_incoming_hop() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/headers",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let map: BTreeMap<String, String> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();
                    Ok(Some(HttpResponseData::json(200, &map)?))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let res = raw_request(
        env.proxy.port(),
        "GET",
        "/headers",
        &[
            ("Authorization", "api"),
            ("Proxy-Authorization", "proxy"),
            ("Connection", "X-Local"),
            ("X-Local", "local"),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, 200);
    let headers: BTreeMap<String, String> = serde_json::from_str(&res.body).unwrap();
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("api")
    );
    assert!(!headers.contains_key("proxy-authorization"));
    assert!(!headers.contains_key("x-local"));
    env.dispose().await;
}

#[tokio::test]
async fn proxy_28_forwards_ws_credentials_default_isolated_and_mapped() {
    let env = TestEnv::new().await;
    let received: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let received_cb = Arc::clone(&received);
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/echo",
            Some(Arc::new(move |req, accept| {
                let received = Arc::clone(&received_cb);
                Box::pin(async move {
                    let map: BTreeMap<String, String> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();
                    *received.lock().unwrap() = map;
                    let ws = accept().await?;
                    ws.send_text("ready");
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    let cases: Vec<(ProxyConfig, Option<&str>, Option<&str>)> = vec![
        (
            ProxyConfig::new(format!("{}/", env.upstream.public_url())),
            Some("site"),
            Some("site=1"),
        ),
        (
            ProxyConfig::new(format!("{}/", env.upstream.public_url())).with_isolate_origin(true),
            Some("site"),
            None,
        ),
        (
            ProxyConfig::new(format!("{}/", env.upstream.public_url()))
                .with_request_header("authorization", "x-auth")
                .with_request_header("cookie", "x-cookie"),
            Some("api"),
            Some("api=1"),
        ),
    ];

    for (cfg, expected_auth, expected_cookie) in cases {
        received.lock().unwrap().clear();
        let scoped_ctx = Context::new();
        let scoped_srv = Server::start(&scoped_ctx, ServerConfig::new(0))
            .await
            .unwrap();
        let scoped_http = Http::register(&scoped_ctx, HttpConfig::default()).unwrap();
        let _h = register(&scoped_ctx, cfg).unwrap();

        let ws_url = format!("{}/echo", scoped_srv.public_url().replacen("http", "ws", 1));
        let ws = scoped_http
            .ws(
                &ws_url,
                Some(HttpConfig {
                    headers: HeaderPatch::new()
                        .set("authorization", "site")
                        .set("cookie", "site=1")
                        .set("proxy-authorization", "proxy")
                        .set("x-auth", "api")
                        .set("x-cookie", "api=1"),
                    ..HttpConfig::default()
                }),
            )
            .unwrap();
        let _ = ws.recv().await;
        ws.close(1000, "");

        let got = received.lock().unwrap().clone();
        assert_eq!(got.get("authorization").map(String::as_str), expected_auth);
        assert_eq!(got.get("cookie").map(String::as_str), expected_cookie);
        assert!(!got.contains_key("proxy-authorization"));

        scoped_ctx.fiber().dispose().await.unwrap();
    }

    env.dispose().await;
}

#[tokio::test]
async fn proxy_29_passes_upstream_redirects_through_get_and_post() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/old",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    Ok(Some(
                        HttpResponseData::empty(302)
                            .with_status_text("Found")
                            .with_header("location", "/new"),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    env.upstream
        .post(
            &env.upstream_ctx,
            "/old",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    Ok(Some(
                        HttpResponseData::empty(307)
                            .with_status_text("Temporary Redirect")
                            .with_header("location", "/new"),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut get_cfg = RequestConfig::new();
    get_cfg.redirect = RedirectMode::Manual;
    let r_get = env
        .client
        .request(&format!("{}/old", env.proxy.public_url()), get_cfg)
        .await
        .unwrap();
    assert_eq!(r_get.status, 302);
    assert_eq!(r_get.headers.get("location"), Some("/new"));
    assert_eq!(r_get.text().await.unwrap(), "");

    let mut post_cfg = RequestConfig::new();
    post_cfg.method = Some("POST".to_owned());
    post_cfg.body = RequestBody::text("payload");
    post_cfg.redirect = RedirectMode::Manual;
    let r_post = env
        .client
        .request(&format!("{}/old", env.proxy.public_url()), post_cfg)
        .await
        .unwrap();
    assert_eq!(r_post.status, 307);
    assert_eq!(r_post.headers.get("location"), Some("/new"));
    assert_eq!(r_post.text().await.unwrap(), "");

    env.dispose().await;
}

#[tokio::test]
async fn proxy_30_error_handling_504_502_400_and_intercepted_http_headers() {
    let env = TestEnv::new().await;
    let upstream_url = env.upstream.public_url();

    // 504 on timeout
    env.upstream
        .get(
            &env.upstream_ctx,
            "/slow",
            Arc::new(|_, _, _| {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok(Some(HttpResponseData::text(200, "late")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    {
        let ctx = Context::new();
        let srv = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
        let http = Http::register(
            &ctx,
            HttpConfig {
                timeout: Some(50),
                ..HttpConfig::default()
            },
        )
        .unwrap();
        let _h = register(&ctx, ProxyConfig::new(format!("{upstream_url}/"))).unwrap();
        let res = http
            .request(
                &format!("{}/slow", srv.public_url()),
                RequestConfig {
                    config: HttpConfig {
                        timeout: Some(2_000),
                        ..HttpConfig::default()
                    },
                    ..RequestConfig::new()
                },
            )
            .await
            .unwrap();
        assert_eq!(res.status, 504);
        let body = res.text().await.unwrap();
        assert!(body.is_empty());
        assert!(!body.contains(&upstream_url));
        ctx.fiber().dispose().await.unwrap();
    }

    // 502 on unreachable upstream
    {
        let dead_ctx = Context::new();
        let dead_srv = Server::start(&dead_ctx, ServerConfig::new(0))
            .await
            .unwrap();
        let dead_url = dead_srv.public_url();
        dead_ctx.fiber().dispose().await.unwrap();

        let (ctx, srv, http, _h) = setup_scoped_proxy(format!("{dead_url}/"), |c| c).await;
        let res = http
            .request(
                &format!("{}/unreachable", srv.public_url()),
                RequestConfig::new(),
            )
            .await
            .unwrap();
        assert_eq!(res.status, 502);
        let body = res.text().await.unwrap();
        assert!(body.is_empty());
        assert!(!body.contains(&dead_url));
        ctx.fiber().dispose().await.unwrap();
    }

    // 400 for invalid WebSocket target
    {
        let (ctx, srv, _http, _h) = setup_scoped_proxy("", |c| c).await;
        let (status, _) = raw_upgrade(srv.port(), "/not-a-url").await;
        assert_eq!(status, 400);
        ctx.fiber().dispose().await.unwrap();
    }

    // 502 when WebSocket upstream handshake fails
    {
        let (status, body) = raw_upgrade(env.proxy.port(), "/missing-ws-endpoint").await;
        assert_eq!(status, 502);
        assert!(body.is_empty());
        assert!(!body.contains(&upstream_url));
    }

    // 502 without leaking upstream details on connection reset
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reset_port = listener.local_addr().unwrap().port();
        let reset_url = format!("http://127.0.0.1:{reset_port}");
        let accept_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let (ctx, srv, http, _h) = setup_scoped_proxy(format!("{reset_url}/"), |c| c).await;
        let res = http
            .request(&format!("{}/reset", srv.public_url()), RequestConfig::new())
            .await
            .unwrap();
        assert_eq!(res.status, 502);
        let body = res.text().await.unwrap();
        assert!(body.is_empty());
        assert!(!body.contains(&reset_url));
        let _ = accept_task.await;
        ctx.fiber().dispose().await.unwrap();
    }

    // Intercepted std:http default headers merged case-insensitively
    env.upstream
        .get(
            &env.upstream_ctx,
            "/merged-headers",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let map: BTreeMap<String, String> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();
                    Ok(Some(HttpResponseData::json(200, &map)?))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    {
        let ctx = Context::new();
        let srv = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
        let http = Http::register(&ctx, HttpConfig::default()).unwrap();
        let authed = ctx.intercept::<Http>(HttpIntercept {
            headers: HeaderPatch::new()
                .set("Authorization", "Bearer proxy-default")
                .set("X-Proxy-Default", "yes"),
            ..HttpIntercept::default()
        });
        let _h = register(&authed, ProxyConfig::new(format!("{upstream_url}/"))).unwrap();

        let mut c1 = RequestConfig::new();
        c1.config.headers = HeaderPatch::new().set("X-Client", "1");
        let j1: BTreeMap<String, String> = http
            .request(&format!("{}/merged-headers", srv.public_url()), c1)
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            j1.get("authorization").map(String::as_str),
            Some("Bearer proxy-default")
        );
        assert_eq!(j1.get("x-proxy-default").map(String::as_str), Some("yes"));
        assert_eq!(j1.get("x-client").map(String::as_str), Some("1"));

        let mut c2 = RequestConfig::new();
        c2.config.headers = HeaderPatch::new().set("authorization", "Bearer client-override");
        let j2: BTreeMap<String, String> = http
            .request(&format!("{}/merged-headers", srv.public_url()), c2)
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            j2.get("authorization").map(String::as_str),
            Some("Bearer client-override")
        );
        assert_eq!(j2.get("x-proxy-default").map(String::as_str), Some("yes"));

        ctx.fiber().dispose().await.unwrap();
    }

    env.dispose().await;
}

#[tokio::test]
async fn proxy_31_body_limit_enforcement_413_fixed_chunked_and_per_route_overrides() {
    let env = TestEnv::new().await;
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_cb = Arc::clone(&upstream_hits);
    env.upstream
        .post(
            &env.upstream_ctx,
            "/upload",
            Arc::new(move |req, _, _| {
                let hits = Arc::clone(&hits_cb);
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let bytes = req.bytes().await?;
                    Ok(Some(HttpResponseData::text(200, bytes.len().to_string())))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    env.upstream
        .post(
            &env.upstream_ctx,
            "/chunked",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let text = req.text().await?;
                    Ok(Some(HttpResponseData::text(200, text)))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let limited_ctx = Context::new();
    let limited_srv = Server::start(
        &limited_ctx,
        ServerConfig {
            body_limit: BodyLimit::Bytes(64),
            ..ServerConfig::new(0)
        },
    )
    .await
    .unwrap();
    let limited_http = Http::register(&limited_ctx, HttpConfig::default()).unwrap();
    let _h = register(
        &limited_ctx,
        ProxyConfig::new(format!("{}/", env.upstream.public_url())),
    )
    .unwrap();

    // Fixed-length POST exceeding bodyLimit -> 413 without hitting upstream
    let mut cfg = RequestConfig::new();
    cfg.method = Some("POST".to_owned());
    cfg.body = RequestBody::text("a".repeat(1024));
    let res = limited_http
        .request(&format!("{}/upload", limited_srv.public_url()), cfg)
        .await
        .unwrap();
    assert_eq!(res.status, 413);
    assert_eq!(
        res.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({
            "status": 413,
            "message": "Payload Too Large",
            "code": "PAYLOAD_TOO_LARGE",
        })
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // Chunked POST exceeding bodyLimit -> 413 (not 502)
    let chunk = "a".repeat(64);
    let chunks: Vec<&str> = vec![chunk.as_str(); 16];
    let chunked_res = send_chunked_post(limited_srv.port(), "/chunked", &chunks).await;
    assert_eq!(chunked_res.status, 413);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&chunked_res.body).unwrap(),
        serde_json::json!({
            "status": 413,
            "message": "Payload Too Large",
            "code": "PAYLOAD_TOO_LARGE",
        })
    );

    // Per-route bodyLimit overrides (2048, 0/Unlimited, Unlimited)
    let override_ctx = Context::new();
    let override_srv = Server::start(
        &override_ctx,
        ServerConfig {
            body_limit: BodyLimit::Bytes(64),
            ..ServerConfig::new(0)
        },
    )
    .await
    .unwrap();
    let override_http = Http::register(&override_ctx, HttpConfig::default()).unwrap();

    for (prefix, limit) in [
        ("/limit-2048", BodyLimit::Bytes(2048)),
        ("/limit-zero", BodyLimit::from_bytes(0)),
        ("/limit-inf", BodyLimit::Unlimited),
    ] {
        let scoped = override_ctx.intercept::<Server>(
            ServerIntercept::with_path(prefix)
                .with_route("ALL {/*path}", RouteOptions::new().with_body_limit(limit)),
        );
        let _h = register(
            &scoped,
            ProxyConfig::new(format!("{}/", env.upstream.public_url())),
        )
        .unwrap();
    }

    let payload = "a".repeat(1024);
    for prefix in ["/limit-2048", "/limit-zero", "/limit-inf"] {
        let mut c = RequestConfig::new();
        c.method = Some("POST".to_owned());
        c.body = RequestBody::text(payload.clone());
        let r = override_http
            .request(&format!("{}{prefix}/upload", override_srv.public_url()), c)
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.text().await.unwrap(), "1024");
    }

    override_ctx.fiber().dispose().await.unwrap();
    limited_ctx.fiber().dispose().await.unwrap();
    env.dispose().await;
}

#[tokio::test]
async fn proxy_32_streams_upstream_chunks_before_upstream_eof() {
    use futures_util::stream;

    let env = TestEnv::new().await;
    let release_second = Arc::new(tokio::sync::Notify::new());
    let release_for_upstream = Arc::clone(&release_second);

    env.upstream
        .get(
            &env.upstream_ctx,
            "/live-proxy-stream",
            Arc::new(move |_req, res, _next| {
                let release = Arc::clone(&release_for_upstream);
                Box::pin(async move {
                    res.set_header("content-type", "text/plain");
                    let s = stream::unfold(0u8, move |step| {
                        let release = Arc::clone(&release);
                        async move {
                            match step {
                                0 => Some((
                                    Ok(cordis_server::Bytes::from_static(b"UPSTREAM-ONE-")),
                                    1,
                                )),
                                1 => {
                                    release.notified().await;
                                    Some((
                                        Ok(cordis_server::Bytes::from_static(b"UPSTREAM-TWO")),
                                        2,
                                    ))
                                }
                                _ => None,
                            }
                        }
                    });
                    res.set_body_stream(Box::pin(s));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut sock = TcpStream::connect(("127.0.0.1", env.proxy.port()))
        .await
        .unwrap();
    let req = format!(
        "GET /live-proxy-stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        env.proxy.port()
    );
    sock.write_all(req.as_bytes()).await.unwrap();

    let mut received = Vec::new();
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0, "proxy closed before first upstream chunk arrived");
            received.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&received).contains("UPSTREAM-ONE-") {
                break;
            }
        }
    })
    .await
    .expect("first proxied chunk did not arrive before upstream EOF");
    assert!(!String::from_utf8_lossy(&received).contains("UPSTREAM-TWO"));

    release_second.notify_one();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), sock.read_to_end(&mut rest))
        .await
        .expect("proxied stream did not complete")
        .unwrap();
    received.extend_from_slice(&rest);
    let full = String::from_utf8_lossy(&received);
    assert!(full.contains("UPSTREAM-ONE-"));
    assert!(full.contains("UPSTREAM-TWO"));

    env.dispose().await;
}

#[tokio::test]
async fn proxy_33_preserves_multi_value_request_and_response_headers() {
    let env = TestEnv::new().await;

    // 1. Upstream echoes repeated request headers and returns two Set-Cookie headers.
    env.upstream
        .get(
            &env.upstream_ctx,
            "/multi-headers",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let cookies: Vec<String> = req
                        .headers()
                        .iter()
                        .filter(|(k, _)| *k == "cookie")
                        .map(|(_, v)| v.to_owned())
                        .collect();
                    let accepts: Vec<String> = req
                        .headers()
                        .iter()
                        .filter(|(k, _)| *k == "accept")
                        .map(|(_, v)| v.to_owned())
                        .collect();
                    res.append_header("set-cookie", "sid=one; Path=/");
                    res.append_header("set-cookie", "prefs=dark; HttpOnly");
                    let _ = res.json(&serde_json::json!({
                        "cookies": cookies,
                        "accepts": accepts,
                    }));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let resp = raw_request(
        env.proxy.port(),
        "GET",
        "/multi-headers",
        &[
            ("Cookie", "a=1"),
            ("Cookie", "b=2"),
            ("Accept", "text/html"),
            ("Accept", "application/json"),
        ],
        None,
    )
    .await;
    assert_eq!(resp.status, 200);
    let set_cookies: Vec<&str> = resp
        .headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(set_cookies, vec!["sid=one; Path=/", "prefs=dark; HttpOnly"]);

    let json: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
    let cookie_joined = json["cookies"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    assert!(
        cookie_joined.contains("a=1") && cookie_joined.contains("b=2"),
        "expected both cookies upstream, got {json}"
    );
    let accept_joined = json["accepts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(
        accept_joined.contains("text/html") && accept_joined.contains("application/json"),
        "expected both accept values upstream, got {json}"
    );

    // 2. With isolate_origin: true, Set-Cookie headers are stripped.
    let mut iso_cfg = ProxyConfig::new(format!("{}/", env.upstream.public_url()));
    iso_cfg.isolate_origin = true;
    env.handle.update(iso_cfg).unwrap();

    let iso_resp = raw_request(env.proxy.port(), "GET", "/multi-headers", &[], None).await;
    assert_eq!(iso_resp.status, 200);
    assert!(iso_resp.header("set-cookie").is_none());

    // Restore default config for WS test
    env.handle
        .update(ProxyConfig::new(format!("{}/", env.upstream.public_url())))
        .unwrap();

    // 3. Repeated headers on WebSocket handshake through proxy
    let seen_ws_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen_clone = Arc::clone(&seen_ws_headers);
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/ws-multi",
            Some(Arc::new(move |req, accept| {
                let seen = Arc::clone(&seen_clone);
                Box::pin(async move {
                    *seen.lock().unwrap() = req.headers().to_vec();
                    let _ws = accept().await?;
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    let mut sock = TcpStream::connect(("127.0.0.1", env.proxy.port()))
        .await
        .unwrap();
    let upgrade_req = format!(
        "GET /ws-multi HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Cookie: w1=1\r\n\
         Cookie: w2=2\r\n\
         Accept: text/plain\r\n\
         Accept: application/octet-stream\r\n\r\n",
        env.proxy.port()
    );
    sock.write_all(upgrade_req.as_bytes()).await.unwrap();
    let mut head_buf = [0u8; 1024];
    let n = sock.read(&mut head_buf).await.unwrap();
    let head_str = String::from_utf8_lossy(&head_buf[..n]);
    assert!(
        head_str.starts_with("HTTP/1.1 101"),
        "expected 101 upgrade, got: {head_str}"
    );
    let captured = seen_ws_headers.lock().unwrap().clone();
    let ws_cookie: String = captured
        .iter()
        .filter(|(k, _)| k == "cookie")
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let ws_accept: String = captured
        .iter()
        .filter(|(k, _)| k == "accept")
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(
        ws_cookie.contains("w1=1") && ws_cookie.contains("w2=2"),
        "expected both WS cookies upstream, got {captured:?}"
    );
    assert!(
        ws_accept.contains("text/plain") && ws_accept.contains("application/octet-stream"),
        "expected both WS accept headers upstream, got {captured:?}"
    );
    drop(sock);

    env.dispose().await;
}

/// Writes an unmasked server->client RFC 6455 frame.
async fn write_raw_server_frame(sock: &mut TcpStream, fin: bool, opcode: u8, payload: &[u8]) {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f));
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    sock.write_all(&frame).await.unwrap();
    sock.flush().await.unwrap();
}

/// Reads a single RFC 6455 frame (unmasked or masked) from a TCP stream.
async fn read_raw_ws_frame(sock: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    if sock.read_exact(&mut header).await.is_err() {
        return None;
    }
    let opcode = header[0] & 0x0f;
    let masked = (header[1] & 0x80) != 0;
    let mut len = (header[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        sock.read_exact(&mut ext).await.ok()?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        sock.read_exact(&mut ext).await.ok()?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    if masked {
        sock.read_exact(&mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; len];
    sock.read_exact(&mut payload).await.ok()?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some((opcode, payload))
}

/// Performs a raw RFC 6455 server handshake on `sock`, optionally echoing `negotiated_protocol`.
async fn accept_raw_ws_handshake(sock: &mut TcpStream, negotiated_protocol: Option<&str>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF during raw WS handshake");
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let req_str = String::from_utf8_lossy(&buf);
    let key = req_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim().to_owned())
        })
        .expect("missing Sec-WebSocket-Key");

    // Compute Sec-WebSocket-Accept using ntex's built-in RFC 6455 helper.
    let accept_val = ntex::ws::hash_key(key.as_bytes()).unwrap();
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept_val}\r\n"
    );
    if let Some(proto) = negotiated_protocol {
        resp.push_str(&format!("Sec-WebSocket-Protocol: {proto}\r\n"));
    }
    resp.push_str("\r\n");
    sock.write_all(resp.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();
}

#[tokio::test]
async fn proxy_34_ws_continuation_frames_max_payload_ping_pong_subprotocol_and_abrupt_eof() {
    // Raw TCP upstream WS server exercising:
    // Conn 1: subprotocol negotiation + fragmented text & binary continuation frames + Ping->Pong + abrupt EOF
    // Conn 2: oversized fragmented message exceeding proxy max_payload -> 1009 close
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    let pong_received = Arc::new(Mutex::new(None::<Vec<u8>>));
    let pong_clone = Arc::clone(&pong_received);

    let upstream_task = tokio::spawn(async move {
        // Connection 1
        let (mut s1, _) = listener.accept().await.unwrap();
        accept_raw_ws_handshake(&mut s1, Some("chat.v2")).await;

        // Send upstream Ping and expect Pong with matching payload
        write_raw_server_frame(&mut s1, true, 0x9, b"hb-ping").await;
        let pong = tokio::time::timeout(Duration::from_secs(2), read_raw_ws_frame(&mut s1))
            .await
            .expect("timed out waiting for Pong")
            .expect("EOF waiting for Pong");
        assert_eq!(pong.0, 0xA, "expected Pong opcode 0xA");
        *pong_clone.lock().unwrap() = Some(pong.1);

        // Send fragmented text message across 3 frames
        write_raw_server_frame(&mut s1, false, 0x1, b"hello ").await;
        write_raw_server_frame(&mut s1, false, 0x0, b"frag ").await;
        write_raw_server_frame(&mut s1, true, 0x0, b"world").await;

        // Send fragmented binary message across 2 frames
        write_raw_server_frame(&mut s1, false, 0x2, &[1, 2, 3]).await;
        write_raw_server_frame(&mut s1, true, 0x0, &[4, 5, 6]).await;

        // Wait briefly so downstream reads both messages, then abruptly drop TCP socket (no Close frame)
        tokio::time::sleep(Duration::from_millis(80)).await;
        drop(s1);

        // Connection 2: oversized fragmented message (> 32 bytes max_payload)
        let (mut s2, _) = listener.accept().await.unwrap();
        accept_raw_ws_handshake(&mut s2, None).await;
        write_raw_server_frame(&mut s2, false, 0x1, &[b'a'; 20]).await;
        write_raw_server_frame(&mut s2, true, 0x0, &[b'b'; 20]).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), read_raw_ws_frame(&mut s2)).await;
        drop(s2);
    });

    let ctx = Context::new();
    let proxy_srv = Server::start(
        &ctx,
        ServerConfig {
            max_payload: 32,
            ..ServerConfig::new(0)
        },
    )
    .await
    .unwrap();
    let _http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _handle = register(
        &ctx,
        ProxyConfig::new(format!("http://127.0.0.1:{upstream_port}/")),
    )
    .unwrap();

    // --- Connection 1: subprotocol, ping/pong, fragmented text & binary, abrupt EOF ---
    let mut ds1 = TcpStream::connect(("127.0.0.1", proxy_srv.port()))
        .await
        .unwrap();
    let req1 = format!(
        "GET /ws HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: chat.v1, chat.v2\r\n\r\n",
        proxy_srv.port()
    );
    ds1.write_all(req1.as_bytes()).await.unwrap();

    // Read HTTP 101 response headers carefully (without eating subsequent WS frames)
    let mut head_bytes = Vec::new();
    let mut byte = [0u8; 1];
    while !head_bytes.ends_with(b"\r\n\r\n") {
        let n = ds1.read(&mut byte).await.unwrap();
        assert!(n > 0);
        head_bytes.push(byte[0]);
    }
    let head1 = String::from_utf8_lossy(&head_bytes);
    assert!(
        head1.starts_with("HTTP/1.1 101"),
        "expected 101, got {head1}"
    );
    assert!(
        head1
            .to_ascii_lowercase()
            .contains("sec-websocket-protocol: chat.v2"),
        "expected negotiated Sec-WebSocket-Protocol: chat.v2, got {head1}"
    );

    let f1 = tokio::time::timeout(Duration::from_secs(2), read_raw_ws_frame(&mut ds1))
        .await
        .expect("timed out waiting for reassembled text")
        .expect("EOF waiting for reassembled text");
    assert_eq!(f1.0, 0x1);
    assert_eq!(String::from_utf8_lossy(&f1.1), "hello frag world");

    let f2 = tokio::time::timeout(Duration::from_secs(2), read_raw_ws_frame(&mut ds1))
        .await
        .expect("timed out waiting for reassembled binary")
        .expect("EOF waiting for reassembled binary");
    assert_eq!(f2.0, 0x2);
    assert_eq!(f2.1, vec![1, 2, 3, 4, 5, 6]);

    // After upstream abruptly drops TCP, downstream must receive a Close frame or EOF promptly
    let closed_on_eof = tokio::time::timeout(Duration::from_secs(2), async {
        matches!(read_raw_ws_frame(&mut ds1).await, Some((0x8, _)) | None)
    })
    .await
    .unwrap_or(false);
    assert!(
        closed_on_eof,
        "downstream socket should close promptly on abrupt upstream EOF"
    );
    assert_eq!(
        *pong_received.lock().unwrap(),
        Some(b"hb-ping".to_vec()),
        "proxy must reply to upstream Ping with matching Pong"
    );

    // --- Connection 2: oversized fragmented upstream payload -> 1009 ---
    let mut ds2 = TcpStream::connect(("127.0.0.1", proxy_srv.port()))
        .await
        .unwrap();
    let req2 = format!(
        "GET /ws-big HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n",
        proxy_srv.port()
    );
    ds2.write_all(req2.as_bytes()).await.unwrap();
    let mut head2_bytes = Vec::new();
    while !head2_bytes.ends_with(b"\r\n\r\n") {
        let n = ds2.read(&mut byte).await.unwrap();
        assert!(n > 0);
        head2_bytes.push(byte[0]);
    }
    let f_close = tokio::time::timeout(Duration::from_secs(2), read_raw_ws_frame(&mut ds2))
        .await
        .expect("timed out waiting for 1009 close")
        .expect("EOF waiting for 1009 close");
    assert_eq!(f_close.0, 0x8, "expected Close frame on payload overflow");
    assert!(f_close.1.len() >= 2);
    let close_code = u16::from_be_bytes([f_close.1[0], f_close.1[1]]);
    assert_eq!(close_code, 1009, "expected 1009 Message Too Big");

    upstream_task.await.unwrap();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_35_streams_delete_body_and_ws_handshake_timeout_504() {
    // 1. DELETE request with body is forwarded to upstream (not dropped).
    let env = TestEnv::new().await;
    env.upstream
        .delete(
            &env.upstream_ctx,
            "/items/42",
            Arc::new(|req, _, _| {
                Box::pin(async move {
                    let body = req.text().await?;
                    Ok(Some(HttpResponseData::text(200, format!("deleted:{body}"))))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let mut del_cfg = RequestConfig::new();
    del_cfg.method = Some("DELETE".to_owned());
    del_cfg.body = RequestBody::text("reason=expired");
    let del_res = env
        .client
        .request(&format!("{}/items/42", env.proxy.public_url()), del_cfg)
        .await
        .unwrap();
    assert_eq!(del_res.status, 200);
    assert_eq!(del_res.text().await.unwrap(), "deleted:reason=expired");
    env.dispose().await;

    // 2. WebSocket upstream handshake timeout returns 504 Gateway Timeout.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_port = stall_listener.local_addr().unwrap().port();
    let stall_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = stall_listener.accept().await {
            // Keep the TCP socket open without sending an HTTP 101 response.
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let ctx = Context::new();
    let srv = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let _http = Http::register(
        &ctx,
        HttpConfig {
            timeout: Some(80),
            ..HttpConfig::default()
        },
    )
    .unwrap();
    let _h = register(
        &ctx,
        ProxyConfig::new(format!("http://127.0.0.1:{stall_port}/")),
    )
    .unwrap();

    let (status, body) = raw_upgrade(srv.port(), "/stalled-ws").await;
    assert_eq!(
        status, 504,
        "expected 504 Gateway Timeout on stalled WS handshake"
    );
    assert!(body.is_empty());

    stall_task.abort();
    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_36_ws_executes_http_websocket_interceptor_and_honors_proxy_agent_and_no_proxy() {
    use cordis_core::EventOptions;
    use cordis_http::HttpWebSocketEvent;

    // Upstream WebSocket server that echoes the received `x-ws-interceptor` header + message.
    let upstream_ctx = Context::new();
    let upstream = Server::start(&upstream_ctx, ServerConfig::new(0))
        .await
        .unwrap();
    let ws_handler: WsHandler = Arc::new(|req, accept| {
        Box::pin(async move {
            let tag = req
                .header("x-ws-interceptor")
                .unwrap_or_else(|| "missing".to_owned());
            let ws = accept().await?;
            let ws_echo = ws.clone();
            ws.on_message(move |msg| {
                if let cordis_server::WsMessage::Text(t) = msg {
                    ws_echo.send_text(format!("{tag}:{t}"));
                }
            });
            Ok(None)
        })
    });
    upstream
        .ws(&upstream_ctx, "/ws", Some(ws_handler), RouteOptions::new())
        .unwrap();

    // Minimal HTTP CONNECT tunnel proxy to verify `proxy_agent` / `no_proxy` on WS upgrades.
    let connect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connect_port = connect_listener.local_addr().unwrap().port();
    let connect_hits = Arc::new(AtomicUsize::new(0));
    let connect_hits_task = Arc::clone(&connect_hits);
    let connect_task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = connect_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&connect_hits_task);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                while buf.len() < 8192 {
                    match client.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            buf.push(b[0]);
                            if buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let target = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                if target.is_empty() {
                    return;
                }
                let Ok(mut target_stream) = TcpStream::connect(target).await else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut target_stream).await;
            });
        }
    });

    // 1. Proxy with `proxy_agent` and an `HttpWebSocketEvent` cascade interceptor.
    let proxy_ctx = Context::new();
    let proxy_srv = Server::start(&proxy_ctx, ServerConfig::new(0))
        .await
        .unwrap();
    let _proxy_http = Http::register(
        &proxy_ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{connect_port}")),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let intercepted_urls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let urls_ref = Arc::clone(&intercepted_urls);
    proxy_ctx
        .events()
        .on_cascade::<HttpWebSocketEvent, _>(
            move |payload, next| {
                urls_ref.lock().unwrap().push(payload.url.to_string());
                payload
                    .init
                    .lock()
                    .unwrap()
                    .headers
                    .set("x-ws-interceptor", "active");
                next()
            },
            EventOptions::prepend(),
        )
        .unwrap();

    let _proxy_handle = register(
        &proxy_ctx,
        ProxyConfig::new(format!("{}/", upstream.public_url())),
    )
    .unwrap();

    let client_ctx = Context::new();
    let client = Http::register(&client_ctx, HttpConfig::default()).unwrap();
    let ws1 = client
        .ws(&format!("ws://127.0.0.1:{}/ws", proxy_srv.port()), None)
        .unwrap();
    ws1.ready()
        .await
        .expect("proxied WS through CONNECT tunnel");
    ws1.send(WsMessage::Text("ping1".to_owned())).unwrap();
    let msg1 = tokio::time::timeout(Duration::from_secs(3), ws1.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(msg1, WsMessage::Text("active:ping1".to_owned()));
    ws1.close(1000, "done");
    assert_eq!(
        connect_hits.load(Ordering::SeqCst),
        1,
        "expected proxied WS upgrade to tunnel through HttpConfig::proxy_agent"
    );
    assert_eq!(intercepted_urls.lock().unwrap().len(), 1);
    proxy_ctx.fiber().dispose().await.unwrap();

    // 2. Proxy with `proxy_agent` + matching `no_proxy` bypasses the CONNECT tunnel.
    let bypass_ctx = Context::new();
    let bypass_srv = Server::start(&bypass_ctx, ServerConfig::new(0))
        .await
        .unwrap();
    let _bypass_http = Http::register(
        &bypass_ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{connect_port}")),
            no_proxy: Some(vec!["127.0.0.1".to_owned()]),
            ..HttpConfig::default()
        },
    )
    .unwrap();
    let _bypass_handle = register(
        &bypass_ctx,
        ProxyConfig::new(format!("{}/", upstream.public_url())),
    )
    .unwrap();

    let ws2 = client
        .ws(&format!("ws://127.0.0.1:{}/ws", bypass_srv.port()), None)
        .unwrap();
    ws2.ready()
        .await
        .expect("proxied WS bypassing CONNECT via no_proxy");
    ws2.send(WsMessage::Text("ping2".to_owned())).unwrap();
    let msg2 = tokio::time::timeout(Duration::from_secs(3), ws2.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(msg2, WsMessage::Text("missing:ping2".to_owned()));
    ws2.close(1000, "done");
    assert_eq!(
        connect_hits.load(Ordering::SeqCst),
        1,
        "expected no_proxy to bypass proxy_agent for proxied WS upgrade"
    );

    connect_task.abort();
    client_ctx.fiber().dispose().await.unwrap();
    bypass_ctx.fiber().dispose().await.unwrap();
    upstream_ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_37_ws_auto_pong_keeps_heartbeat_server_alive_and_proxy_sends_single_pong() {
    // Part A: A `ClientWebSocket` connected directly to a heartbeat-enabled `cordis-server`
    // stays alive across multiple heartbeat timeout windows without manual caller Pong replies.
    let hb_ctx = Context::new();
    let hb_srv = Server::start(
        &hb_ctx,
        ServerConfig {
            port: 0,
            heartbeat_interval_ms: Some(50),
            heartbeat_timeout_ms: Some(60),
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let hb_handler: WsHandler = Arc::new(|_req, accept| {
        Box::pin(async move {
            let ws = accept().await?;
            let ws_echo = ws.clone();
            ws.on_message(move |msg| ws_echo.send(msg));
            Ok(None)
        })
    });
    hb_srv
        .ws(&hb_ctx, "/hb", Some(hb_handler), RouteOptions::new())
        .unwrap();

    let client_ctx = Context::new();
    let client = Http::register(&client_ctx, HttpConfig::default()).unwrap();
    let hb_ws = client
        .ws(&format!("ws://127.0.0.1:{}/hb", hb_srv.port()), None)
        .unwrap();
    hb_ws.ready().await.unwrap();

    // Wait across >4 heartbeat interval + timeout windows without sending any manual Pong.
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert!(
        !hb_ws.is_closed(),
        "heartbeat-enabled server must not drop ClientWebSocket when transport auto-replies Pong"
    );
    hb_ws
        .send(WsMessage::Text("still-alive".to_owned()))
        .unwrap();

    // Drain any forwarded Ping frames until we receive the echoed Text message.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut saw_echo = false;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), hb_ws.recv())
            .await
            .unwrap()
        {
            Some(Ok(WsMessage::Ping(_))) => continue,
            Some(Ok(WsMessage::Text(t))) => {
                assert_eq!(t, "still-alive");
                saw_echo = true;
                break;
            }
            other => panic!("unexpected message on heartbeat WS: {other:?}"),
        }
    }
    assert!(saw_echo, "expected text echo after surviving heartbeats");
    hb_ws.close(1000, "done");

    // Part B: WebSocket proxy relay sends exactly ONE Pong per upstream Ping (no duplicate Pong).
    let upstream_pongs = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));

    struct UpstreamPingProbeFactory {
        pongs: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl ntex::service::Service<ntex::web::ws::WsSink, ntex::ws::Frame> for UpstreamPingProbeFactory {
        type Res = Option<ntex::ws::Message>;
        type Error = std::io::Error;

        async fn call(
            &self,
            frame: ntex::ws::Frame,
            ctx: ntex::service::Ctx<'_, Self, ntex::web::ws::WsSink>,
        ) -> Result<Self::Res, Self::Error> {
            match frame {
                ntex::ws::Frame::Text(b) if b.as_ref() == b"ping-me" => {
                    ctx.st()
                        .send(ntex::ws::Message::Ping(ntex::util::Bytes::from_static(
                            b"upstream-ping-1",
                        )))
                        .await
                        .unwrap();
                    Ok(None)
                }
                ntex::ws::Frame::Pong(b) => {
                    self.pongs.lock().unwrap().push(b.to_vec());
                    Ok(None)
                }
                ntex::ws::Frame::Close(r) => Ok(Some(ntex::ws::Message::Close(r))),
                _ => Ok(None),
            }
        }
    }

    let (up_port_tx, up_port_rx) = tokio::sync::oneshot::channel::<u16>();
    let up_pongs_srv = Arc::clone(&upstream_pongs);
    std::thread::spawn(move || {
        let sys = ntex::rt::System::new("test-proxy-ws-ping-up", ntex::rt::DefaultRuntime);
        sys.block_on(async move {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let _ = up_port_tx.send(port);

            let server = ntex::web::HttpServer::new(async move |_| {
                let p = Arc::clone(&up_pongs_srv);
                ntex::web::App::new().route(
                    "/ws",
                    ntex::web::get().to(move |req: ntex::web::HttpRequest| {
                        let p = Arc::clone(&p);
                        async move {
                            ntex::web::ws::start(&req, None, UpstreamPingProbeFactory { pongs: p })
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

    let up_port = up_port_rx.await.unwrap();
    let proxy_ctx = Context::new();
    let proxy_srv = Server::start(&proxy_ctx, ServerConfig::new(0))
        .await
        .unwrap();
    let _proxy_http = Http::register(&proxy_ctx, HttpConfig::default()).unwrap();
    let _proxy_handle = register(
        &proxy_ctx,
        ProxyConfig::new(format!("http://127.0.0.1:{up_port}/")),
    )
    .unwrap();

    let ds_ws = client
        .ws(&format!("ws://127.0.0.1:{}/ws", proxy_srv.port()), None)
        .unwrap();
    ds_ws.ready().await.unwrap();
    ds_ws.send(WsMessage::Text("ping-me".to_owned())).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if !upstream_pongs.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for upstream Pong through proxy"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Wait briefly to confirm no second duplicate Pong arrives.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        *upstream_pongs.lock().unwrap(),
        vec![b"upstream-ping-1".to_vec()],
        "proxy must deliver exactly one Pong per upstream Ping"
    );

    ds_ws.close(1000, "done");
    client_ctx.fiber().dispose().await.unwrap();
    proxy_ctx.fiber().dispose().await.unwrap();
    hb_ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn proxy_ssrf_and_encoded_dot_traversal_guards() {
    let env = TestEnv::new().await;
    env.upstream
        .get(
            &env.upstream_ctx,
            "/secret",
            Arc::new(|_, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, "top-secret"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    env.upstream
        .get(
            &env.upstream_ctx,
            "/api/v1/ok",
            Arc::new(|_, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, "prefix-ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();
    env.upstream
        .ws(
            &env.upstream_ctx,
            "/ws",
            Some(Arc::new(|_req, accept| {
                Box::pin(async move {
                    let ws = accept().await?;
                    let ws_send = ws.clone();
                    ws.on_message(move |msg| ws_send.send(msg));
                    Ok(None)
                })
            })),
            RouteOptions::new(),
        )
        .unwrap();

    // 1. Prefix proxy blocks encoded and double-encoded dot traversal with 400 Bad Request.
    {
        let (ctx, srv, _http, _h) =
            setup_scoped_proxy(format!("{}/api/v1/", env.upstream.public_url()), |c| c).await;
        for payload in [
            "/%2e%2e/%2e%2e/secret",
            "/%2E%2e/%2e%2E/secret",
            "/%2e%2e%2f%2e%2e%2fsecret",
            "/%252e%252e/%252e%252e/secret",
        ] {
            let res = raw_request(srv.port(), "GET", payload, &[], None).await;
            assert_eq!(res.status, 400, "expected 400 for traversal {payload}");
            assert!(
                res.body.is_empty(),
                "error response must not leak details: {:?}",
                res.body
            );
        }
        let ok_res = raw_request(srv.port(), "GET", "/ok", &[], None).await;
        assert_eq!(ok_res.status, 200);
        assert_eq!(ok_res.body, "prefix-ok");
        ctx.fiber().dispose().await.unwrap();
    }

    // 2. Open (`""`) and scheme (`"http:"`) modes block 127.0.0.1 and localhost by default
    //    for both HTTP and WebSocket, and allow them when `allow_private_targets: true`.
    let up_port = env.upstream.port();
    for target in ["", "http:"] {
        let http_127 = if target.is_empty() {
            format!("/http://127.0.0.1:{up_port}/secret")
        } else {
            format!("///127.0.0.1:{up_port}/secret")
        };
        let http_localhost = if target.is_empty() {
            format!("/http://localhost:{up_port}/secret")
        } else {
            format!("///localhost:{up_port}/secret")
        };
        let ws_127 = if target.is_empty() {
            format!("/http://127.0.0.1:{up_port}/ws")
        } else {
            format!("///127.0.0.1:{up_port}/ws")
        };
        let ws_localhost = if target.is_empty() {
            format!("/http://localhost:{up_port}/ws")
        } else {
            format!("///localhost:{up_port}/ws")
        };

        // Default (`allow_private_targets = false`) blocks HTTP and WS without leaking IP/URL.
        let (ctx, srv, _http, handle) = setup_scoped_proxy(target, |c| c).await;
        for path in [&http_127, &http_localhost] {
            let res = raw_request(srv.port(), "GET", path, &[], None).await;
            assert_eq!(
                res.status, 400,
                "expected 400 for blocked HTTP target {target:?} -> {path}"
            );
            assert!(res.body.is_empty());
            assert!(!res.body.contains("127.0.0.1"));
        }
        for path in [&ws_127, &ws_localhost] {
            let (status, body) = raw_upgrade(srv.port(), path).await;
            assert_eq!(
                status, 400,
                "expected 400 for blocked WS target {target:?} -> {path}"
            );
            assert!(body.is_empty());
            assert!(!body.contains("127.0.0.1"));
        }

        // Enabling `allow_private_targets = true` permits HTTP and WS forwarding.
        handle
            .update(ProxyConfig::new(target).with_allow_private_targets(true))
            .unwrap();
        for path in [&http_127, &http_localhost] {
            let res = raw_request(srv.port(), "GET", path, &[], None).await;
            assert_eq!(
                res.status, 200,
                "expected 200 when allow_private_targets=true for {target:?} -> {path}"
            );
            assert_eq!(res.body, "top-secret");
        }
        let ws_base = srv.public_url().replacen("http", "ws", 1);
        let ws = _http.ws(&format!("{ws_base}{ws_127}"), None).unwrap();
        ws.send(WsMessage::Text("ssrf-opt-in".to_owned())).unwrap();
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            WsMessage::Text("ssrf-opt-in".to_owned())
        );
        ws.close(1000, "");

        ctx.fiber().dispose().await.unwrap();
    }

    env.dispose().await;
}

#[tokio::test]
async fn proxy_ssrf_fail_closed_reserved_ipv6_and_unresolvable_dns() {
    let blocked_targets = [
        "192.0.0.1:80",
        "198.18.0.1:80",
        "240.0.0.1:80",
        "[64:ff9b::127.0.0.1]:80",
        "[64:ff9b:1::1]:80",
        "[2002:7f00:1::1]:80",
        "[2001::1]:80",
        "[::ffff:0:127.0.0.1]:80",
        "[100::1]:80",
        "nonexistent.cordis.invalid:80",
    ];

    for target in ["", "http:"] {
        let (ctx, srv, _http, _handle) = setup_scoped_proxy(target, |c| c).await;
        for host in blocked_targets {
            let path = if target.is_empty() {
                format!("/http://{host}/probe")
            } else {
                format!("///{host}/probe")
            };

            let res = raw_request(srv.port(), "GET", &path, &[], None).await;
            assert_eq!(
                res.status, 400,
                "expected 400 Bad Request for blocked HTTP target {target:?} -> {path}"
            );
            assert!(res.body.is_empty());

            let (ws_status, ws_body) = raw_upgrade(srv.port(), &path).await;
            assert_eq!(
                ws_status, 400,
                "expected 400 Bad Request for blocked WS target {target:?} -> {path}"
            );
            assert!(ws_body.is_empty());
        }
        ctx.fiber().dispose().await.unwrap();
    }
}

#[tokio::test]
async fn pinned_https_dialing_preserves_tls_sni_and_certificate_verification() {
    use cordis_http::HttpTlsConfig;
    use cordis_server::ServerTlsConfig;

    let cert = rcgen::generate_simple_self_signed(vec!["pinned-tls.cordis.invalid".to_owned()])
        .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();

    let upstream_ctx = Context::new();
    let upstream_cfg =
        ServerConfig::new(0).with_tls(ServerTlsConfig::from_pem(cert_pem.clone(), key_pem));
    let upstream = Server::start(&upstream_ctx, upstream_cfg).await.unwrap();
    upstream
        .get(
            &upstream_ctx,
            "/sni-check",
            Arc::new(|_req, _, _| {
                Box::pin(async move { Ok(Some(HttpResponseData::text(200, "tls-ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let client_ctx = Context::new();
    let tls_cfg = HttpTlsConfig::new().with_custom_ca_pem(cert_pem);
    let http = Http::register(
        &client_ctx,
        HttpConfig {
            tls: Some(tls_cfg),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    let up_addr: std::net::SocketAddr = format!("127.0.0.1:{}", upstream.port()).parse().unwrap();
    let url = format!(
        "https://pinned-tls.cordis.invalid:{}/sni-check",
        upstream.port()
    );
    let resp = http
        .request(&url, RequestConfig::new().pinned_addrs(vec![up_addr]))
        .await
        .expect("pinned HTTPS request with matching SNI cert must succeed without DNS");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "tls-ok");

    // Mismatched hostname against the same pinned TLS server must fail certificate verification.
    let bad_url = format!(
        "https://wrong-host.cordis.invalid:{}/sni-check",
        upstream.port()
    );
    let bad_res = http
        .request(&bad_url, RequestConfig::new().pinned_addrs(vec![up_addr]))
        .await;
    assert!(
        bad_res.is_err(),
        "pinned HTTPS request with mismatched SNI hostname must fail TLS verification"
    );

    client_ctx.fiber().dispose().await.unwrap();
    upstream_ctx.fiber().dispose().await.unwrap();
}
