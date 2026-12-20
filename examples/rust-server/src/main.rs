#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::{Component, Context, EffectOutput, Fiber, FiberSnapshot};
use cordis_server::{HttpError, RouteOptions, Server, ServerConfig};
use serde::{Deserialize, Serialize};

const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HealthResponse {
    ok: bool,
    service: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoRequest {
    message: String,
    count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoResponse {
    reply: String,
    count: u32,
}

/// Registers fiber-scoped HTTP routes on `server` inside a dedicated child component fiber.
///
/// Disposing the returned [`Fiber`] automatically unregisters every route it created while
/// leaving the server itself running.
async fn mount_routes(
    ctx: &Context,
    server: Arc<Server>,
) -> Result<Fiber, Box<dyn std::error::Error>> {
    let routes = Component::new(move |route_ctx| {
        let server = Arc::clone(&server);

        server
            .get(
                &route_ctx,
                "/health",
                Arc::new(|_req, res, _next| {
                    Box::pin(async move {
                        res.json(&HealthResponse {
                            ok: true,
                            service: "cordis-rust-server".to_owned(),
                        })?;
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| cordis_core::CoreError::custom(err.to_string()))?;

        server
            .get(
                &route_ctx,
                "/hello/:name",
                Arc::new(|req, res, _next| {
                    Box::pin(async move {
                        let name = req.params().get("name").unwrap_or("world");
                        res.text(format!("Hello, {name}!"));
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| cordis_core::CoreError::custom(err.to_string()))?;

        server
            .post(
                &route_ctx,
                "/rpc/echo",
                Arc::new(|req, res, _next| {
                    Box::pin(async move {
                        let body = req.bytes().await?;
                        let payload: EchoRequest = postcard::from_bytes(&body).map_err(|err| {
                            HttpError::new(400, Some(format!("invalid postcard payload: {err}")))
                        })?;
                        let reply = EchoResponse {
                            reply: format!("echo: {}", payload.message),
                            count: payload.count.saturating_add(1),
                        };
                        let encoded = postcard::to_allocvec(&reply).map_err(|err| {
                            HttpError::new(500, Some(format!("postcard encode failed: {err}")))
                        })?;
                        res.set_header("content-type", POSTCARD_CONTENT_TYPE)
                            .bytes(encoded);
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| cordis_core::CoreError::custom(err.to_string()))?;

        Ok(EffectOutput::None)
    });

    let fiber = ctx.components().use_component(routes)?;
    let snapshot = fiber.settle().await;
    if snapshot != FiberSnapshot::Active {
        return Err(format!("route fiber failed to activate: {snapshot:?}").into());
    }
    Ok(fiber)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3000);

    let ctx = Context::new();
    let config = ServerConfig {
        host: "127.0.0.1".to_owned(),
        port,
        max_port: Some(port.saturating_add(10)),
        ..ServerConfig::default()
    };

    let server = Arc::new(Server::start(&ctx, config).await?);
    let _route_fiber = mount_routes(&ctx, Arc::clone(&server)).await?;

    let base_url = server.public_url();
    println!("cordis-server listening on {base_url}");
    println!("  GET  {base_url}/health");
    println!("  GET  {base_url}/hello/cordis");
    println!("  POST {base_url}/rpc/echo  (Content-Type: {POSTCARD_CONTENT_TYPE})");
    println!("Press Ctrl+C to shut down cleanly...");

    tokio::signal::ctrl_c().await?;
    println!("Shutting down cordis-server...");
    ctx.fiber().dispose().await?;
    println!("Shutdown complete.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
