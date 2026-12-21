use super::catalog::TemplateFile;

pub(super) const RUST_APP_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "rust-toolchain.toml",
        contents: r#"[toolchain]
channel = "1.100.1"
components = ["rustfmt", "clippy"]
"#,
    },
    TemplateFile {
        path: "Cargo.toml",
        contents: r#"[workspace]
resolver = "3"

[package]
name = "{{project_name}}"
version = "0.1.0"
edition = "2024"
rust-version = "1.100.1"
publish = false

[dependencies]
cordis-core = "0.1.0"
cordis-server = "0.1.0"
futures-util = "0.3.34"
ntex = { version = "4.13.2", features = ["tokio"] }
postcard = { version = "1.2.0", features = ["alloc"] }
serde = { version = "1.0.230", features = ["derive"] }
tokio = { version = "1.54.2", features = ["io-util", "macros", "net", "rt-multi-thread", "signal"] }
"#,
    },
    TemplateFile {
        path: "src/main.rs",
        contents: r#"#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberSnapshot};
use cordis_server::{HttpError, POSTCARD_CONTENT_TYPE, RouteOptions, Server, ServerConfig};
use futures_util::future;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HealthPayload {
    service: String,
    status: String,
}

fn build_health_payload() -> HealthPayload {
    HealthPayload {
        service: "{{project_name}}".to_string(),
        status: "ok".to_string(),
    }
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
                        let payload = future::ready(build_health_payload()).await;
                        let encoded = postcard::to_allocvec(&payload).map_err(|err| {
                            HttpError::new(500, Some(format!("postcard encode failed: {err}")))
                        })?;
                        res.set_header("content-type", POSTCARD_CONTENT_TYPE)
                            .bytes(encoded);
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| CoreError::custom(err.to_string()))?;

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
    println!("{{project_name}} listening on {base_url}");
    println!("  GET {base_url}/health  (Content-Type: {POSTCARD_CONTENT_TYPE})");
    println!("Press Ctrl+C to shut down cleanly...");

    tokio::signal::ctrl_c().await?;
    ctx.fiber().dispose().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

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
}
"#,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}}
# Validate with `cordis check`, diagnose with `cordis doctor`, and run with `cordis run`.
# Add WebAssembly Component Model plugins (.wasm) as entries in this list:
# - id: my-plugin
#   name: ./target/wasm32-wasip2/release/my_plugin.wasm
#   config:
#     greeting: Hello
[]
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/target\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal Cordis Rust application starter targeting Rust `1.100.1` with `cordis-core`, `cordis-server`, `ntex`, `tokio`, `serde`, `futures-util`, and `postcard` (zero `regex` dependencies).

## Development

```bash
cargo check
cargo test
cargo run
cordis check
cordis doctor
cordis run
```
"#,
    },
];
