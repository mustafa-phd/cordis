#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::Context;
use cordis_server::{Server, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use {{crate_name}}::{HealthPayload, build_health_payload, mount_routes};

async fn send_get(port: u16, path: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to server");
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write request");
    stream.flush().await.expect("flush request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");

    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("valid HTTP response headers");
    let status = String::from_utf8_lossy(&raw[..split])
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    (status, raw[split + 4..].to_vec())
}

#[test]
fn health_payload_postcard_round_trip() {
    let payload = build_health_payload();
    let encoded = postcard::to_allocvec(&payload).expect("encode payload");
    let decoded: HealthPayload = postcard::from_bytes(&encoded).expect("decode payload");
    assert_eq!(decoded, payload);
    assert_eq!(decoded.service, "{{project_name}}");
    assert_eq!(decoded.status, "ok");
}

#[tokio::test]
async fn cordis_server_health_endpoint_postcard_round_trip() {
    let ctx = Context::new();
    let server = Arc::new(
        Server::start(&ctx, ServerConfig::default())
            .await
            .expect("start server on ephemeral port"),
    );
    let route_fiber = mount_routes(&ctx, Arc::clone(&server))
        .await
        .expect("mount route fiber");
    let port = server.port();

    let (status, body) = send_get(port, "/health").await;
    assert_eq!(status, 200);
    let decoded: HealthPayload = postcard::from_bytes(&body).expect("decode health payload");
    assert_eq!(decoded, build_health_payload());

    route_fiber.dispose().await.expect("dispose route fiber");
    let (after_status, _) = send_get(port, "/health").await;
    assert_eq!(after_status, 404);

    ctx.fiber().dispose().await.expect("dispose root fiber");
}
