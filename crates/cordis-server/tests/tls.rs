#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::{Context, PostcardCodec};
use cordis_fs::Fs;
use cordis_http::{
    Http, HttpConfig, HttpTlsConfig, NtexHttpTransport, RequestConfig, WsMessage,
    build_rustls_client_config,
};
use cordis_server::{
    HttpResponseData, RouteOptions, Server, ServerConfig, ServerTlsConfig, WsHandler,
    WsMessage as ServerWsMsg,
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct SelfSignedMaterial {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
}

fn generate_localhost_cert() -> SelfSignedMaterial {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate self-signed cert");
    SelfSignedMaterial {
        cert_pem: cert.pem().into_bytes(),
        key_pem: signing_key.serialize_pem().into_bytes(),
    }
}

/// Spawns a minimal HTTP `CONNECT` tunneling proxy on `127.0.0.1:0` and returns `(port, connect_count, task)`.
async fn spawn_connect_proxy() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&count_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while buf.len() < 8192 {
                    match client.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            buf.push(byte[0]);
                            if buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                if !method.eq_ignore_ascii_case("CONNECT") || target.is_empty() {
                    let _ = client
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                        .await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (port, count, task)
}

#[tokio::test]
async fn tls_https_and_wss_negotiate_pq_x25519mlkem768() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");

    // Verify public_url uses https:// for TLS-enabled servers on custom ports and port 443.
    let port = server.port();
    assert_eq!(server.public_url(), format!("https://127.0.0.1:{port}"));
    server.set_port(443);
    assert_eq!(server.public_url(), "https://127.0.0.1");
    server.set_port(port);

    // Register HTTP and WebSocket echo routes.
    server
        .get(
            &ctx,
            "/hello",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "pq-tls-ok"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let ws_echo_handler: WsHandler = Arc::new(|_req, accept| {
        Box::pin(async move {
            let ws = accept().await?;
            let ws_echo = ws.clone();
            ws.on_message(move |msg| match msg {
                ServerWsMsg::Text(t) => ws_echo.send_text(format!("wss:{t}")),
                ServerWsMsg::Binary(b) => ws_echo.send_binary(b),
            });
            Ok(None)
        })
    });
    server
        .ws(&ctx, "/ws", Some(ws_echo_handler), RouteOptions::new())
        .unwrap();

    // 1. Direct rustls handshake with default PQ-preferred config explicitly verifies
    //    TLS 1.3 + X25519MLKEM768 key exchange group negotiation.
    let client_tls_default = HttpTlsConfig::new().with_custom_ca_pem(mat.cert_pem.clone());
    let rustls_cfg = build_rustls_client_config(&client_tls_default, vec![b"http/1.1".to_vec()])
        .expect("client tls");
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut conn = ClientConnection::new(rustls_cfg, server_name).unwrap();
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.complete_io(&mut tcp).expect("TLS handshake");
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    let kex = conn
        .negotiated_key_exchange_group()
        .expect("negotiated key exchange group");
    assert_eq!(
        kex.name(),
        NamedGroup::X25519MLKEM768,
        "expected X25519MLKEM768 hybrid PQ key exchange"
    );
    drop(tcp);

    // 2. End-to-end HTTPS + WSS via cordis-http with strict PQ mode (`require_pq_kex = true`).
    let strict_tls = HttpTlsConfig::new()
        .with_custom_ca_pem(mat.cert_pem.clone())
        .with_require_pq_kex(true);
    let transport = Arc::new(NtexHttpTransport::with_tls_config(strict_tls).expect("transport"));
    let http =
        Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap();

    let resp = http
        .request(
            &format!("https://localhost:{port}/hello"),
            RequestConfig::new(),
        )
        .await
        .expect("HTTPS GET over PQ TLS");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "pq-tls-ok");

    let ws = http
        .ws(&format!("wss://localhost:{port}/ws"), None)
        .expect("open WSS");
    ws.ready().await.expect("WSS handshake over PQ TLS");
    ws.send(WsMessage::Text("hybrid-pq".to_owned())).unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(3), ws.recv())
        .await
        .expect("timeout waiting for WSS echo")
        .expect("WSS stream closed")
        .expect("WSS recv error");
    assert_eq!(echoed, WsMessage::Text("wss:hybrid-pq".to_owned()));
    ws.close(1000, "done");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn tls_strict_pq_server_rejects_classical_only_client() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let strict_server_tls = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone())
        .with_require_pq_kex(true);
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(strict_server_tls))
        .await
        .expect("start strict PQ TLS server");
    let port = server.port();

    // Build a classical-only rustls client (X25519 only, no ML-KEM).
    let mut classical_provider = aws_lc_rs::default_provider();
    classical_provider
        .kx_groups
        .retain(|g| g.name() == NamedGroup::X25519);
    let mut roots = RootCertStore::empty();
    let mut cursor = std::io::Cursor::new(mat.cert_pem.as_slice());
    for cert in rustls_pemfile::certs(&mut cursor) {
        roots.add(cert.unwrap()).unwrap();
    }
    let classical_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let mut conn =
        ClientConnection::new(classical_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let handshake_res = conn.complete_io(&mut tcp);
    assert!(
        handshake_res.is_err(),
        "expected strict PQ server to reject classical-only X25519 client"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn tls_https_and_wss_through_http_connect_proxy_tunnel() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone())
        .with_require_pq_kex(true);
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    server
        .get(
            &ctx,
            "/proxied",
            Arc::new(|_req, _res, _next| {
                Box::pin(async { Ok(Some(HttpResponseData::text(200, "via-connect-pq"))) })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let ws_tunnel_handler: WsHandler = Arc::new(|_req, accept| {
        Box::pin(async move {
            let ws = accept().await?;
            let ws_echo = ws.clone();
            ws.on_message(move |msg| {
                if let ServerWsMsg::Text(t) = msg {
                    ws_echo.send_text(format!("tunnel:{t}"));
                }
            });
            Ok(None)
        })
    });
    server
        .ws(
            &ctx,
            "/proxied-ws",
            Some(ws_tunnel_handler),
            RouteOptions::new(),
        )
        .unwrap();

    let (proxy_port, connect_count, proxy_task) = spawn_connect_proxy().await;

    let client_tls = HttpTlsConfig::new()
        .with_custom_ca_pem(mat.cert_pem.clone())
        .with_require_pq_kex(true);
    let transport = Arc::new(NtexHttpTransport::with_tls_config(client_tls).expect("transport"));
    let http = Http::register_with(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://127.0.0.1:{proxy_port}")),
            ..HttpConfig::default()
        },
        Arc::new(Fs::new()),
        transport,
    )
    .unwrap();

    // HTTPS GET over CONNECT tunnel + PQ TLS
    let resp = http
        .request(
            &format!("https://localhost:{port}/proxied"),
            RequestConfig::new(),
        )
        .await
        .expect("HTTPS GET through CONNECT proxy");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "via-connect-pq");
    assert_eq!(connect_count.load(Ordering::SeqCst), 1);

    // WSS over CONNECT tunnel + PQ TLS
    let ws = http
        .ws(&format!("wss://localhost:{port}/proxied-ws"), None)
        .expect("open WSS via CONNECT proxy");
    ws.ready()
        .await
        .expect("WSS handshake through CONNECT proxy");
    ws.send(WsMessage::Text("hello".to_owned())).unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(3), ws.recv())
        .await
        .expect("timeout waiting for tunneled WSS echo")
        .expect("WSS closed")
        .expect("WSS recv error");
    assert_eq!(echoed, WsMessage::Text("tunnel:hello".to_owned()));
    ws.close(1000, "done");
    assert_eq!(connect_count.load(Ordering::SeqCst), 2);

    proxy_task.abort();
    ctx.fiber().dispose().await.unwrap();
}

#[test]
fn tls_configs_round_trip_via_postcard() {
    let server_tls = ServerTlsConfig::from_pem(b"CERT".to_vec(), b"KEY".to_vec())
        .with_client_ca_pem(b"CA".to_vec())
        .with_require_client_cert(true)
        .with_alpn_protocols(vec![b"http/1.1".to_vec()])
        .with_require_pq_kex(true);
    let encoded = server_tls.to_postcard().expect("encode ServerTlsConfig");
    assert_eq!(
        ServerTlsConfig::from_postcard(&encoded).expect("decode ServerTlsConfig"),
        server_tls
    );

    let client_tls = HttpTlsConfig::new()
        .with_custom_ca_pem(b"ROOT".to_vec())
        .with_require_pq_kex(true)
        .with_session_cache_capacity(128);
    let encoded_client = client_tls.to_postcard().expect("encode HttpTlsConfig");
    assert_eq!(
        HttpTlsConfig::from_postcard(&encoded_client).expect("decode HttpTlsConfig"),
        client_tls
    );
}
