#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::Context;
use cordis_example_rust_server::{EchoRequest, EchoResponse, POSTCARD_CONTENT_TYPE, mount_routes};
use cordis_server::{Server, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct RawResponse {
    status: u16,
    body: Vec<u8>,
}

async fn send_http(
    port: u16,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> RawResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to server");
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(bytes) = body {
        head.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    }
    head.push_str("\r\n");

    stream
        .write_all(head.as_bytes())
        .await
        .expect("write request head");
    if let Some(bytes) = body {
        stream.write_all(bytes).await.expect("write request body");
    }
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

    RawResponse {
        status,
        body: raw[split + 4..].to_vec(),
    }
}

#[tokio::test]
async fn fiber_scoped_routes_handle_requests_and_dispose_cleanly() {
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

    // 1. GET /health
    let health = send_http(port, "GET", "/health", None, None).await;
    assert_eq!(health.status, 200);
    let health_body = String::from_utf8_lossy(&health.body);
    assert!(health_body.contains("\"ok\":true"));
    assert!(health_body.contains("cordis-rust-server"));

    // 2. GET /hello/:name
    let hello = send_http(port, "GET", "/hello/cordis", None, None).await;
    assert_eq!(hello.status, 200);
    assert_eq!(String::from_utf8_lossy(&hello.body), "Hello, cordis!");

    // 3. POST /rpc/echo with binary postcard payload
    let req_bytes = postcard::to_allocvec(&EchoRequest {
        message: "native-rust".to_owned(),
        count: 41,
    })
    .expect("encode EchoRequest");
    let rpc = send_http(
        port,
        "POST",
        "/rpc/echo",
        Some(POSTCARD_CONTENT_TYPE),
        Some(&req_bytes),
    )
    .await;
    assert_eq!(rpc.status, 200);
    let decoded: EchoResponse = postcard::from_bytes(&rpc.body).expect("decode EchoResponse");
    assert_eq!(
        decoded,
        EchoResponse {
            reply: "echo: native-rust".to_owned(),
            count: 42,
        }
    );

    // 4. Disposing the route fiber automatically unregisters its routes.
    route_fiber.dispose().await.expect("dispose route fiber");
    let after_dispose = send_http(port, "GET", "/health", None, None).await;
    assert_eq!(after_dispose.status, 404);

    // 5. Disposing the root fiber shuts down the server cleanly.
    ctx.fiber().dispose().await.expect("dispose root fiber");
}
