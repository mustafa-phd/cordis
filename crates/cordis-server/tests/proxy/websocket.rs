use super::harness::*;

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
async fn proxy_38_ws_relays_upstream_burst_over_256_frames_without_dropping_downstream() {
    const BURST_COUNT: usize = 350;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();

    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        accept_raw_ws_handshake(&mut sock, None).await;

        for i in 0..BURST_COUNT {
            if i % 2 == 0 {
                let payload = format!("burst-text-{i}");
                write_raw_server_frame(&mut sock, true, 0x1, payload.as_bytes()).await;
            } else {
                let payload = format!("burst-bin-{i}");
                write_raw_server_frame(&mut sock, true, 0x2, payload.as_bytes()).await;
            }
        }
        write_raw_server_frame(&mut sock, true, 0x8, &1000u16.to_be_bytes()).await;
        // Keep socket open briefly while the proxy finishes relaying the burst.
        let _ = tokio::time::timeout(Duration::from_secs(5), read_raw_ws_frame(&mut sock)).await;
    });

    let proxy_ctx = Context::new();
    let proxy_srv = Server::start(&proxy_ctx, ServerConfig::new(0))
        .await
        .unwrap();
    let _proxy_http = Http::register(&proxy_ctx, HttpConfig::default()).unwrap();
    let _proxy_handle = register(
        &proxy_ctx,
        ProxyConfig::new(format!("http://127.0.0.1:{upstream_port}/")),
    )
    .unwrap();

    let mut ds = TcpStream::connect(("127.0.0.1", proxy_srv.port()))
        .await
        .unwrap();
    let req = format!(
        "GET /ws-burst HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n",
        proxy_srv.port()
    );
    ds.write_all(req.as_bytes()).await.unwrap();

    let mut head_bytes = Vec::new();
    let mut byte = [0u8; 1];
    while !head_bytes.ends_with(b"\r\n\r\n") {
        let n = ds.read(&mut byte).await.unwrap();
        assert!(n > 0);
        head_bytes.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head_bytes);
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got {head}"
    );

    // Pause briefly to simulate a slower downstream consumer so the proxy's 256-slot outbound
    // queue fills and exercises async backpressure instead of terminating the peer.
    tokio::time::sleep(Duration::from_millis(30)).await;

    for i in 0..BURST_COUNT {
        let (opcode, payload) =
            tokio::time::timeout(Duration::from_secs(5), read_raw_ws_frame(&mut ds))
                .await
                .unwrap_or_else(|_| panic!("timed out reading proxied burst frame {i}"))
                .unwrap_or_else(|| panic!("unexpected EOF at proxied burst frame {i}"));
        if i % 2 == 0 {
            assert_eq!(opcode, 0x1, "frame {i} expected text opcode");
            assert_eq!(payload, format!("burst-text-{i}").as_bytes());
        } else {
            assert_eq!(opcode, 0x2, "frame {i} expected binary opcode");
            assert_eq!(payload, format!("burst-bin-{i}").as_bytes());
        }
    }

    let close_frame = tokio::time::timeout(Duration::from_secs(5), read_raw_ws_frame(&mut ds))
        .await
        .expect("timed out waiting for close frame after burst")
        .expect("expected close frame after burst");
    assert_eq!(close_frame.0, 0x8);
    assert!(close_frame.1.len() >= 2);
    assert_eq!(
        u16::from_be_bytes([close_frame.1[0], close_frame.1[1]]),
        1000
    );

    upstream_task.await.unwrap();
    proxy_ctx.fiber().dispose().await.unwrap();
}
