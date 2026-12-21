use std::sync::Arc;
use std::time::Duration;

use cordis_core::Context;
use cordis_http::{Http, HttpConfig, HttpErrorCode, HttpTransport, NtexHttpTransport, WsMessage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::harness::accept_raw_ws_handshake;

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

#[tokio::test]
async fn ws_immediate_close_after_ready_completes_handshake_reliably() {
    struct CloseEchoService;

    impl ntex::service::Service<ntex::web::ws::WsSink, ntex::ws::Frame> for CloseEchoService {
        type Res = Option<ntex::ws::Message>;
        type Error = std::io::Error;

        async fn call(
            &self,
            frame: ntex::ws::Frame,
            _ctx: ntex::service::Ctx<'_, Self, ntex::web::ws::WsSink>,
        ) -> Result<Self::Res, Self::Error> {
            match frame {
                ntex::ws::Frame::Close(reason) => Ok(Some(ntex::ws::Message::Close(reason))),
                _ => Ok(None),
            }
        }
    }

    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel::<u16>();
    std::thread::spawn(move || {
        let sys = ntex::rt::System::new("test-ws-close-race-srv", ntex::rt::DefaultRuntime);
        sys.block_on(async move {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let _ = addr_tx.send(port);

            let server = ntex::web::HttpServer::new(async move |_| {
                ntex::web::App::new().route(
                    "/close-echo",
                    ntex::web::get().to(|req: ntex::web::HttpRequest| async move {
                        ntex::web::ws::start(&req, None, CloseEchoService)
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

    for i in 0..25 {
        let reason = format!("bye-{i}");
        let ws = http
            .ws(&format!("ws://127.0.0.1:{port}/close-echo"), None)
            .unwrap();
        ws.ready().await.unwrap();
        ws.close(1000, &reason);

        let echoed = tokio::time::timeout(Duration::from_secs(3), ws.recv())
            .await
            .unwrap_or_else(|_| panic!("iteration {i}: timed out waiting for echoed Close"))
            .unwrap_or_else(|| panic!("iteration {i}: stream closed before echoed Close"))
            .unwrap_or_else(|e| panic!("iteration {i}: recv error: {e:?}"));
        assert_eq!(
            echoed,
            WsMessage::Close { code: 1000, reason },
            "iteration {i}: unexpected close message"
        );
        assert!(ws.is_closed());
    }

    ctx.fiber().dispose().await.unwrap();
}
