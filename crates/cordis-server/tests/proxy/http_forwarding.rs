use super::harness::*;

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
