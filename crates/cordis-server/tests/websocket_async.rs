use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_core::lock::lock;
use cordis_server::websocket::{
    DEFAULT_WS_RECV_QUEUE_CAPACITY, DEFAULT_WS_SEND_QUEUE_CAPACITY, ServerWebSocket, WsConfig,
    WsMessage, WsReadyState, WsRecvOverflowPolicy, WsSendError, accept_ntex_websocket,
};
use cordis_server::{RouteOptions, Server, ServerConfig, WsAcceptOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

struct RawWsClient {
    stream: TcpStream,
    leftover: Vec<u8>,
}

impl RawWsClient {
    async fn connect(port: u16, path: &str) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect ws tcp");
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write upgrade request");
        stream.flush().await.expect("flush upgrade request");

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.expect("read upgrade response");
            assert!(n > 0, "unexpected EOF during websocket upgrade");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]);
        assert!(
            head.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols, got: {head}"
        );
        let leftover = buf[header_end + 4..].to_vec();
        Self { stream, leftover }
    }

    async fn send_raw_frame(&mut self, opcode: u8, payload: &[u8]) {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0f));
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await.expect("write ws frame");
        self.stream.flush().await.expect("flush ws frame");
    }

    async fn send_text(&mut self, text: &str) {
        self.send_raw_frame(0x1, text.as_bytes()).await;
    }

    async fn send_binary(&mut self, data: &[u8]) {
        self.send_raw_frame(0x2, data).await;
    }

    async fn send_ping(&mut self, payload: &[u8]) {
        self.send_raw_frame(0x9, payload).await;
    }

    async fn send_pong(&mut self, payload: &[u8]) {
        self.send_raw_frame(0xA, payload).await;
    }

    async fn send_close(&mut self) {
        self.send_raw_frame(0x8, &1000u16.to_be_bytes()).await;
    }

    async fn read_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut buf = std::mem::take(&mut self.leftover);
        let mut tmp = [0u8; 4096];
        while buf.len() < 2 {
            let n = self.stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let opcode = buf[0] & 0x0f;
        let masked = (buf[1] & 0x80) != 0;
        let len_code = buf[1] & 0x7f;
        let (len, offset) = if len_code < 126 {
            (len_code as usize, 2)
        } else if len_code == 126 {
            while buf.len() < 4 {
                let n = self.stream.read(&mut tmp).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4)
        } else {
            while buf.len() < 10 {
                let n = self.stream.read(&mut tmp).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let raw_len = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            (raw_len as usize, 10)
        };
        let mask_len = if masked { 4 } else { 0 };
        let total = offset + mask_len + len;
        while buf.len() < total {
            let n = self.stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let payload = buf[offset + mask_len..total].to_vec();
        self.leftover = buf[total..].to_vec();
        Some((opcode, payload))
    }
}

/// Spins up a real `ntex::web::HttpServer` accepting WebSocket upgrades with custom `WsConfig`
/// and returning each accepted `ServerWebSocket` via a channel.
async fn start_custom_ws_server(
    config: WsConfig,
) -> (
    u16,
    tokio::sync::mpsc::UnboundedReceiver<ServerWebSocket>,
    ntex::server::Server,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    let (ws_tx, ws_rx) = tokio::sync::mpsc::unbounded_channel::<ServerWebSocket>();
    let (srv_tx, srv_rx) = oneshot::channel::<ntex::server::Server>();

    std::thread::spawn(move || {
        let rt = ntex::rt::System::new("ws-async-test", ntex::rt::DefaultRuntime);
        rt.block_on(async move {
            let srv = ntex::web::HttpServer::new(async move |_| {
                let tx = ws_tx.clone();
                ntex::web::App::new().default_service(ntex::web::to(
                    move |req: ntex::web::HttpRequest| {
                        let tx = tx.clone();
                        async move {
                            if let Ok(ws) =
                                accept_ntex_websocket(req, WsAcceptOptions::default(), config).await
                            {
                                let _ = tx.send(ws);
                            }
                            ntex::web::HttpResponse::Ok().body("")
                        }
                    },
                ))
            })
            .workers(1)
            .disable_signals()
            .listen(listener, ntex::SharedCfg::default())
            .expect("listen ntex server")
            .run();
            let _ = srv_tx.send(srv.clone());
            let _ = srv.await;
        });
    });

    let srv = tokio::time::timeout(Duration::from_secs(5), srv_rx)
        .await
        .expect("ntex server start timeout")
        .expect("ntex server handle");
    (port, ws_rx, srv)
}

#[test]
fn server_websocket_is_clone_send_sync_and_config_defaults() {
    fn assert_clone_send_sync<T: Clone + Send + Sync>() {}
    assert_clone_send_sync::<ServerWebSocket>();

    let cfg = WsConfig::default();
    assert_eq!(cfg.send_queue_capacity, DEFAULT_WS_SEND_QUEUE_CAPACITY);
    assert_eq!(cfg.send_queue_capacity, 256);
    assert_eq!(cfg.recv_queue_capacity, DEFAULT_WS_RECV_QUEUE_CAPACITY);
    assert_eq!(cfg.recv_queue_capacity, 256);
    assert_eq!(
        cfg.recv_overflow_policy,
        WsRecvOverflowPolicy::CloseConnection
    );
}

#[tokio::test]
async fn send_async_burst_above_send_queue_capacity_delivers_all_in_order() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    const TOTAL: usize = DEFAULT_WS_SEND_QUEUE_CAPACITY + 80; // 336 > 256
    let (done_tx, done_rx) = oneshot::channel::<Result<(), WsSendError>>();
    let done_tx = Arc::new(std::sync::Mutex::new(Some(done_tx)));

    server
        .ws(
            &ctx,
            "/burst",
            Some(Arc::new(move |_req, accept| {
                let done_tx = Arc::clone(&done_tx);
                Box::pin(async move {
                    let ws = accept().await?;
                    tokio::spawn(async move {
                        let mut result = Ok(());
                        for i in 0..TOTAL {
                            let res = if i % 3 == 0 {
                                ws.send_text_async(format!("text-{i}")).await
                            } else if i % 3 == 1 {
                                ws.send_binary_async(format!("bin-{i}").into_bytes()).await
                            } else {
                                ws.send_async(WsMessage::Text(format!("msg-{i}"))).await
                            };
                            if let Err(err) = res {
                                result = Err(err);
                                break;
                            }
                        }
                        if let Some(tx) = lock(&done_tx).take() {
                            let _ = tx.send(result);
                        }
                    });
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .expect("register ws route");

    let mut client = RawWsClient::connect(port, "/burst").await;
    for i in 0..TOTAL {
        let (opcode, payload) = tokio::time::timeout(Duration::from_secs(5), client.read_frame())
            .await
            .expect("read burst frame timeout")
            .expect("expected burst frame");
        if i % 3 == 0 {
            assert_eq!(opcode, 0x1);
            assert_eq!(payload, format!("text-{i}").as_bytes());
        } else if i % 3 == 1 {
            assert_eq!(opcode, 0x2);
            assert_eq!(payload, format!("bin-{i}").as_bytes());
        } else {
            assert_eq!(opcode, 0x1);
            assert_eq!(payload, format!("msg-{i}").as_bytes());
        }
    }

    let send_result = tokio::time::timeout(Duration::from_secs(5), done_rx)
        .await
        .expect("sender completion timeout")
        .expect("sender oneshot");
    assert_eq!(send_result, Ok(()));

    client.send_close().await;
    server.close().await;
    ctx.fiber().dispose().await.expect("dispose fiber");
}

#[tokio::test]
async fn send_async_burst_with_small_custom_send_queue_capacity() {
    let config = WsConfig {
        send_queue_capacity: 2,
        ..WsConfig::default()
    };
    let (port, mut ws_rx, srv) = start_custom_ws_server(config).await;

    let mut client = RawWsClient::connect(port, "/small-send").await;
    let ws = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
        .await
        .expect("accept ws timeout")
        .expect("accepted ws");

    const TOTAL: usize = 64;
    let sender = tokio::spawn(async move {
        for i in 0..TOTAL {
            ws.send_text_async(format!("frame-{i}")).await?;
        }
        Ok::<(), WsSendError>(())
    });

    for i in 0..TOTAL {
        let (opcode, payload) = tokio::time::timeout(Duration::from_secs(5), client.read_frame())
            .await
            .expect("read frame timeout")
            .expect("expected frame");
        assert_eq!(opcode, 0x1);
        assert_eq!(payload, format!("frame-{i}").as_bytes());
    }

    assert_eq!(sender.await.expect("sender task"), Ok(()));
    client.send_close().await;
    srv.stop(false).await;
}

#[tokio::test]
async fn send_async_wakes_and_returns_closed_when_queue_full_and_peer_closes() {
    // Part 1: Deterministic full-queue wakeup verification via bounded test channel.
    for trigger in ["emit_close", "close", "terminate"] {
        let (ws, _data_rx, _ctrl_rx) = ServerWebSocket::new_for_test_with_channels(2);
        assert_eq!(ws.send_text_async("slot-1").await, Ok(()));
        assert_eq!(ws.send_binary_async(vec![2]).await, Ok(()));

        let completed = Arc::new(AtomicBool::new(false));
        let completed_bg = Arc::clone(&completed);
        let ws_bg = ws.clone();
        let blocked_send = tokio::spawn(async move {
            let res = ws_bg.send_async(WsMessage::Text("slot-3".to_owned())).await;
            completed_bg.store(true, Ordering::SeqCst);
            res
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !completed.load(Ordering::SeqCst),
            "send_async must suspend while outbound queue is full ({trigger})"
        );

        match trigger {
            "emit_close" => ws.emit_close(Some(1000), "peer closed".to_owned()),
            "close" => ws.close(Some(1000), Some("closing".to_owned())),
            "terminate" => ws.terminate(),
            _ => unreachable!(),
        }

        let res = tokio::time::timeout(Duration::from_secs(2), blocked_send)
            .await
            .expect("blocked send_async must wake immediately on close")
            .expect("blocked send task");
        assert_eq!(res, Err(WsSendError::Closed));

        // Subsequent sends immediately return Closed.
        assert_eq!(ws.send_text_async("after").await, Err(WsSendError::Closed));
    }

    // Part 2: Real server/client integration test where peer closes mid-stream under small queue.
    let config = WsConfig {
        send_queue_capacity: 2,
        ..WsConfig::default()
    };
    let (port, mut ws_rx, srv) = start_custom_ws_server(config).await;

    let mut client = RawWsClient::connect(port, "/close-mid-stream").await;
    let ws = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
        .await
        .expect("accept ws timeout")
        .expect("accepted ws");

    let payload = vec![b'x'; 8192];
    let sender = tokio::spawn(async move {
        let mut sent = 0usize;
        loop {
            match ws.send_binary_async(payload.clone()).await {
                Ok(()) => sent += 1,
                Err(err) => return (sent, err),
            }
            if sent > 200_000 {
                panic!("expected peer close to terminate send_async loop");
            }
        }
    });

    // Read a couple frames, then close from the client side.
    let _ = tokio::time::timeout(Duration::from_secs(5), client.read_frame())
        .await
        .expect("read initial frame timeout");
    client.send_close().await;
    drop(client);

    let (sent, err) = tokio::time::timeout(Duration::from_secs(5), sender)
        .await
        .expect("sender must exit promptly after peer close")
        .expect("sender task");
    assert!(sent >= 1);
    assert_eq!(err, WsSendError::Closed);

    srv.stop(false).await;
}

#[tokio::test]
async fn recv_async_echo_loop_handles_text_binary_and_returns_none_on_close() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    let (loop_done_tx, loop_done_rx) = oneshot::channel::<usize>();
    let loop_done_tx = Arc::new(std::sync::Mutex::new(Some(loop_done_tx)));

    server
        .ws(
            &ctx,
            "/async-echo",
            Some(Arc::new(move |_req, accept| {
                let loop_done_tx = Arc::clone(&loop_done_tx);
                Box::pin(async move {
                    let ws = accept().await?;
                    tokio::spawn(async move {
                        let mut count = 0usize;
                        while let Some(msg) = ws.recv().await {
                            count += 1;
                            if ws.send_async(msg).await.is_err() {
                                break;
                            }
                        }
                        if let Some(tx) = lock(&loop_done_tx).take() {
                            let _ = tx.send(count);
                        }
                    });
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .expect("register async echo ws route");

    let mut client = RawWsClient::connect(port, "/async-echo").await;

    // Text round-trips
    client.send_text("hello async recv").await;
    let (op, data) = tokio::time::timeout(Duration::from_secs(5), client.read_frame())
        .await
        .expect("read text echo timeout")
        .expect("text echo frame");
    assert_eq!(op, 0x1);
    assert_eq!(data, b"hello async recv");

    client.send_text("").await;
    let (op, data) = tokio::time::timeout(Duration::from_secs(5), client.read_frame())
        .await
        .expect("read empty text echo timeout")
        .expect("empty text echo frame");
    assert_eq!(op, 0x1);
    assert!(data.is_empty());

    // Binary round-trips
    let bin_small = vec![0u8, 1, 2, 254, 255];
    client.send_binary(&bin_small).await;
    let (op, data) = tokio::time::timeout(Duration::from_secs(5), client.read_frame())
        .await
        .expect("read binary echo timeout")
        .expect("binary echo frame");
    assert_eq!(op, 0x2);
    assert_eq!(data, bin_small);

    let bin_large: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    client.send_binary(&bin_large).await;
    let (op, data) = tokio::time::timeout(Duration::from_secs(5), client.read_frame())
        .await
        .expect("read large binary echo timeout")
        .expect("large binary echo frame");
    assert_eq!(op, 0x2);
    assert_eq!(data, bin_large);

    // Client close terminates ws.recv().await with None.
    client.send_close().await;
    let processed = tokio::time::timeout(Duration::from_secs(5), loop_done_rx)
        .await
        .expect("echo loop must exit with None after client close")
        .expect("loop done oneshot");
    assert_eq!(processed, 4);

    server.close().await;
    ctx.fiber().dispose().await.expect("dispose fiber");
}

#[tokio::test]
async fn inbound_overflow_close_connection_sends_clean_close_frame_without_hanging() {
    // Under the default CloseConnection policy, saturating in_rx emits an overflow error,
    // sends a clean RFC 6455 close frame (1008), and closes promptly instead of hanging
    // until a long heartbeat timeout.
    let config = WsConfig {
        recv_queue_capacity: 2,
        heartbeat_interval_ms: Some(5_000),
        heartbeat_timeout_ms: Some(5_000),
        ..WsConfig::default()
    };
    let (port, mut ws_rx, srv) = start_custom_ws_server(config).await;

    let mut client = RawWsClient::connect(port, "/overflow-close").await;
    let ws = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
        .await
        .expect("accept ws timeout")
        .expect("accepted ws");

    let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let errors_cb = Arc::clone(&errors);
    ws.on_error(move |err| {
        lock(&errors_cb).push(err);
    });
    let close_event = Arc::new(std::sync::Mutex::new(None::<(Option<u16>, String)>));
    let close_cb = Arc::clone(&close_event);
    ws.on_close(move |code, reason| {
        *lock(&close_cb) = Some((code, reason));
    });

    // Send 5 frames without draining ws.recv() so frame 3 overflows recv_queue_capacity = 2.
    for i in 0..5 {
        client.send_text(&format!("overflow-{i}")).await;
    }

    // Peer must promptly receive a clean RFC 6455 Close frame (1008), well before the 5s heartbeat.
    let (opcode, payload) = tokio::time::timeout(Duration::from_secs(1), client.read_frame())
        .await
        .expect("close frame must arrive promptly on inbound overflow")
        .expect("expected close frame");
    assert_eq!(opcode, 0x8, "expected Close frame opcode 0x8");
    assert!(payload.len() >= 2, "expected 2-byte close code");
    let wire_code = u16::from_be_bytes([payload[0], payload[1]]);
    assert_eq!(wire_code, 1008);
    assert_eq!(ws.ready_state(), WsReadyState::Closed);
    assert!(
        lock(&errors).iter().any(|e| e.contains("overflow")),
        "expected inbound overflow error, got: {:?}",
        *lock(&errors)
    );
    assert_eq!(
        *lock(&close_event),
        Some((Some(1008), "WebSocket receive queue overflow".to_owned()))
    );

    // Buffered frames prior to overflow remain drainable in FIFO order, followed by None.
    let mut received = Vec::new();
    while let Some(msg) = tokio::time::timeout(Duration::from_secs(2), ws.recv())
        .await
        .expect("recv drain timeout")
    {
        received.push(msg);
    }
    assert_eq!(
        received,
        vec![
            WsMessage::Text("overflow-0".to_owned()),
            WsMessage::Text("overflow-1".to_owned()),
        ]
    );

    srv.stop(false).await;
}

#[tokio::test]
async fn inbound_overflow_drop_newest_keeps_heartbeat_and_ping_pong_alive() {
    let config = WsConfig {
        recv_queue_capacity: 2,
        recv_overflow_policy: WsRecvOverflowPolicy::DropNewest,
        heartbeat_interval_ms: Some(40),
        heartbeat_timeout_ms: Some(120),
        ..WsConfig::default()
    };
    let (port, mut ws_rx, srv) = start_custom_ws_server(config).await;

    let mut client = RawWsClient::connect(port, "/overflow-drop").await;
    let ws = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
        .await
        .expect("accept ws timeout")
        .expect("accepted ws");

    let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let errors_cb = Arc::clone(&errors);
    ws.on_error(move |err| {
        lock(&errors_cb).push(err);
    });

    // Saturate the 2-slot inbound queue without calling ws.recv().
    for i in 0..10 {
        client.send_text(&format!("drop-{i}")).await;
    }

    // Send a client Ping while the inbound queue is completely full.
    client.send_ping(b"client-hb").await;

    // Pump server heartbeat Pings (replying with Pong) across multiple heartbeat windows
    // while verifying we also get the Pong for our own Ping and never get terminated.
    let mut saw_client_pong = false;
    let mut server_pings = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(260);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, client.read_frame()).await {
            Ok(Some((0x9, payload))) => {
                server_pings += 1;
                client.send_pong(&payload).await;
            }
            Ok(Some((0xA, payload))) => {
                if payload == b"client-hb" {
                    saw_client_pong = true;
                }
            }
            Ok(Some((0x8, _))) => {
                panic!("DropNewest must not close or terminate the connection under full in_rx");
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                panic!("unexpected EOF under DropNewest while replying to heartbeats");
            }
            Err(_) => break,
        }
    }

    assert!(
        saw_client_pong,
        "server must reply Pong to client Ping even when in_rx is full"
    );
    assert!(
        server_pings >= 2,
        "expected multiple heartbeat pings to succeed without terminate(), got {server_pings}"
    );
    assert_eq!(ws.ready_state(), WsReadyState::Open);
    assert!(
        !lock(&errors).is_empty(),
        "expected DropNewest to emit inbound overflow error(s)"
    );

    client.send_close().await;
    let mut drained = Vec::new();
    while let Some(msg) = tokio::time::timeout(Duration::from_secs(2), ws.recv())
        .await
        .expect("recv drain timeout")
    {
        drained.push(msg);
    }
    assert_eq!(
        drained,
        vec![
            WsMessage::Text("drop-0".to_owned()),
            WsMessage::Text("drop-1".to_owned()),
        ]
    );

    srv.stop(false).await;
}

#[tokio::test]
async fn recv_queue_capacity_zero_clamps_to_one_and_close_unblocks_backpressure() {
    // 1. recv_queue_capacity = 0 clamps to 1 and delivers frames in order when consumed.
    let config = WsConfig {
        recv_queue_capacity: 0,
        recv_overflow_policy: WsRecvOverflowPolicy::DropNewest,
        ..WsConfig::default()
    };
    let (port, mut ws_rx, srv) = start_custom_ws_server(config).await;

    let mut client = RawWsClient::connect(port, "/clamp").await;
    let ws = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
        .await
        .expect("accept ws timeout")
        .expect("accepted ws");

    let mut got = Vec::new();
    for i in 0..5 {
        client.send_text(&format!("clamp-{i}")).await;
        let msg = tokio::time::timeout(Duration::from_secs(2), ws.recv())
            .await
            .expect("recv timeout")
            .expect("expected clamped frame");
        got.push(msg);
    }
    client.send_close().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), ws.recv())
            .await
            .expect("recv close timeout"),
        None
    );
    assert_eq!(
        got,
        (0..5)
            .map(|i| WsMessage::Text(format!("clamp-{i}")))
            .collect::<Vec<_>>()
    );

    // 2. Flooding while recv_queue_capacity = 0 (clamped to 1) bounds buffered items to <= 1
    //    and server-side close terminates recv() cleanly.
    let mut client2 = RawWsClient::connect(port, "/close-bp").await;
    let ws2 = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
        .await
        .expect("accept ws2 timeout")
        .expect("accepted ws2");

    for i in 0..10 {
        client2.send_text(&format!("flood-{i}")).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    ws2.close(Some(1000), Some("closing under backpressure".to_owned()));

    let mut drained = Vec::new();
    while let Some(msg) = tokio::time::timeout(Duration::from_secs(5), ws2.recv())
        .await
        .expect("recv must return None promptly after close under backpressure")
    {
        drained.push(msg);
    }
    assert_eq!(
        drained,
        vec![WsMessage::Text("flood-0".to_owned())],
        "expected bounded channel to hold at most 1 frame when recv_queue_capacity=0 clamps to 1"
    );

    srv.stop(false).await;
}

#[tokio::test]
async fn on_message_drains_early_post_upgrade_frames_in_fifo_order_without_overtaking() {
    let (port, mut ws_rx, srv) = start_custom_ws_server(WsConfig::default()).await;

    let mut client = RawWsClient::connect(port, "/early-frames").await;
    let ws = tokio::time::timeout(Duration::from_secs(5), ws_rx.recv())
        .await
        .expect("accept ws timeout")
        .expect("accepted ws");

    // Send early frames immediately after upgrade BEFORE registering on_message.
    const EARLY: usize = 8;
    const LATE: usize = 8;
    for i in 0..EARLY {
        client.send_text(&format!("early-{i}")).await;
    }
    // Give the dispatcher a moment to decode and buffer the early frames in in_rx.
    tokio::time::sleep(Duration::from_millis(40)).await;

    let received = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let received_cb = Arc::clone(&received);
    let (all_done_tx, all_done_rx) = oneshot::channel::<()>();
    let all_done_tx = Arc::new(std::sync::Mutex::new(Some(all_done_tx)));
    let all_done_cb = Arc::clone(&all_done_tx);

    // Send late frames concurrently right as on_message begins draining early frames.
    let late_sender = tokio::spawn(async move {
        for i in 0..LATE {
            client.send_text(&format!("late-{i}")).await;
        }
        client.send_close().await;
        client
    });

    ws.on_message(move |msg| {
        if let WsMessage::Text(t) = msg {
            // Brief yield on early frames to widen the window for concurrent late frames
            // attempting to overtake drained frames.
            if t.starts_with("early-") {
                std::thread::sleep(Duration::from_millis(2));
            }
            let mut guard = lock(&received_cb);
            guard.push(t);
            if guard.len() == EARLY + LATE
                && let Some(tx) = lock(&all_done_cb).take()
            {
                let _ = tx.send(());
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(5), all_done_rx)
        .await
        .expect("timed out waiting for early + late frames")
        .expect("all_done oneshot");
    let _client = late_sender.await.expect("late sender task");

    let mut expected = Vec::with_capacity(EARLY + LATE);
    for i in 0..EARLY {
        expected.push(format!("early-{i}"));
    }
    for i in 0..LATE {
        expected.push(format!("late-{i}"));
    }
    assert_eq!(*lock(&received), expected);

    // No messages should remain stranded in in_rx.
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), ws.recv())
            .await
            .expect("recv after close timeout"),
        None
    );

    srv.stop(false).await;
}

#[tokio::test]
async fn callback_mode_dispatches_to_on_message_without_enqueueing_recv() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0))
        .await
        .expect("start server");
    let port = server.port();

    let cb_hits = Arc::new(AtomicUsize::new(0));
    let cb_hits_route = Arc::clone(&cb_hits);
    let (ws_tx, ws_rx) = oneshot::channel::<ServerWebSocket>();
    let ws_tx = Arc::new(std::sync::Mutex::new(Some(ws_tx)));

    server
        .ws(
            &ctx,
            "/cb-only",
            Some(Arc::new(move |_req, accept| {
                let cb_hits = Arc::clone(&cb_hits_route);
                let ws_tx = Arc::clone(&ws_tx);
                Box::pin(async move {
                    let ws = accept().await?;
                    ws.on_message(move |_msg| {
                        cb_hits.fetch_add(1, Ordering::SeqCst);
                    });
                    if let Some(tx) = lock(&ws_tx).take() {
                        let _ = tx.send(ws);
                    }
                    Ok(None)
                })
            })),
            RouteOptions::default(),
        )
        .expect("register cb route");

    let mut client = RawWsClient::connect(port, "/cb-only").await;
    let ws = tokio::time::timeout(Duration::from_secs(5), ws_rx)
        .await
        .expect("ws handle timeout")
        .expect("ws handle");

    client.send_text("cb-1").await;
    client.send_text("cb-2").await;
    client.send_close().await;

    // recv() should yield None immediately after close without receiving the callback-handled frames.
    let recv_res = tokio::time::timeout(Duration::from_secs(5), ws.recv())
        .await
        .expect("recv after close timeout");
    assert_eq!(recv_res, None);
    assert_eq!(cb_hits.load(Ordering::SeqCst), 2);

    server.close().await;
    ctx.fiber().dispose().await.expect("dispose fiber");
}
