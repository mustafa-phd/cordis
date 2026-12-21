use std::sync::Arc;
use std::time::Duration;

use cordis_core::{Context, EffectOutput};
use cordis_http::{Http, HttpConfig, HttpErrorCode, WsMessage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
