#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::Context;
use cordis_example_rust_server::{POSTCARD_CONTENT_TYPE, mount_routes};
use cordis_server::{Server, ServerConfig};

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
