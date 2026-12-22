#![cfg(all(not(target_arch = "wasm32"), feature = "echo"))]

use cordis_core::Context;
use cordis_http::{Http, HttpConfig, RequestBody, RequestConfig};
use cordis_server::echo::{EchoConfig, register};
use cordis_server::{Server, ServerConfig};

#[tokio::test]
async fn echo_http_post_body() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _handle = register(&ctx, EchoConfig::new()).unwrap();

    let mut cfg = RequestConfig::new();
    cfg.method = Some("POST".to_owned());
    cfg.body = RequestBody::text("hello cordis echo");
    let resp = http.request(&server.public_url(), cfg).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "hello cordis echo");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn echo_preserves_content_type() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _handle = register(&ctx, EchoConfig::new()).unwrap();

    let mut cfg = RequestConfig::new();
    cfg.method = Some("POST".to_owned());
    cfg.config.headers = cfg
        .config
        .headers
        .set("content-type", "application/vnd.cordis+binary");
    cfg.body = RequestBody::bytes(vec![0xde, 0xad, 0xbe, 0xef]);

    let resp = http.request(&server.public_url(), cfg).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.headers.get("content-type"),
        Some("application/vnd.cordis+binary")
    );
    assert_eq!(resp.bytes().await.unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn echo_empty_body() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _handle = register(&ctx, EchoConfig::new()).unwrap();

    let mut cfg = RequestConfig::new();
    cfg.method = Some("POST".to_owned());
    let resp = http.request(&server.public_url(), cfg).await.unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.bytes().await.unwrap().is_empty());

    ctx.fiber().dispose().await.unwrap();
}
