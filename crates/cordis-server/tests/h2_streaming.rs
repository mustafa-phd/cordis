#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::Context;
use cordis_http::{HttpTlsConfig, build_rustls_client_config};
use cordis_server::{
    BodyLimit, HttpResponseData, RouteOptions, Server, ServerConfig, ServerTlsConfig,
};
use futures_util::stream;
use ntex::SharedCfg;
use ntex::client::Client;
use ntex::http::{Method, Version};
use ntex::tls::rustls::TlsConnector;
use rcgen::{CertifiedKey, generate_simple_self_signed};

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

/// Runs an HTTP/2-only (ALPN `h2`) ntex client closure on a dedicated ntex System thread.
async fn run_h2_client<F, Fut, T>(cert_pem: Vec<u8>, f: F) -> T
where
    F: FnOnce(Client) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T>,
    T: Send + 'static,
{
    let tls_cfg = HttpTlsConfig::new().with_custom_ca_pem(cert_pem);
    let rustls_cfg =
        build_rustls_client_config(&tls_cfg, vec![b"h2".to_vec()]).expect("build h2 client tls");

    tokio::task::spawn_blocking(move || {
        let sys = ntex::rt::System::new("h2-test-client", ntex::rt::DefaultRuntime);
        sys.block_on(async move {
            let client = Client::builder()
                .tls_connector(TlsConnector::from(rustls_cfg))
                .build(SharedCfg::new("h2-test-client"));
            f(client).await
        })
    })
    .await
    .expect("h2 client task panicked")
}

#[tokio::test]
async fn h2_streamed_post_and_put_without_content_length_deliver_all_chunks() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    server
        .post(
            &ctx,
            "/echo-post",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let has_cl = req.headers().has("content-length");
                    let body = req.bytes().await?;
                    Ok(Some(
                        HttpResponseData::new(200, body)
                            .with_header("content-type", "application/octet-stream")
                            .with_header("x-had-content-length", if has_cl { "1" } else { "0" }),
                    ))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    server
        .put(
            &ctx,
            "/echo-put",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let has_cl = req.headers().has("content-length");
                    let body = req.text().await?;
                    Ok(Some(HttpResponseData::text(200, body).with_header(
                        "x-had-content-length",
                        if has_cl { "1" } else { "0" },
                    )))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (post_ver, post_status, post_cl, post_body, put_ver, put_status, put_cl, put_body) =
        run_h2_client(mat.cert_pem.clone(), move |client| async move {
            let post_chunks: Vec<Result<ntex::util::Bytes, std::io::Error>> = vec![
                Ok(ntex::util::Bytes::from_static(b"chunk-one-")),
                Ok(ntex::util::Bytes::from_static(b"chunk-two-")),
                Ok(ntex::util::Bytes::from_static(b"chunk-three")),
            ];
            let post_resp = client
                .request(Method::POST, format!("https://localhost:{port}/echo-post"))
                .send_stream(stream::iter(post_chunks))
                .await
                .expect("h2 streamed POST");
            let post_ver = post_resp.version();
            let post_status = post_resp.status().as_u16();
            let post_cl = post_resp
                .headers()
                .get("x-had-content-length")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let post_body = post_resp.body().await.expect("read POST response").to_vec();

            let put_chunks: Vec<Result<ntex::util::Bytes, std::io::Error>> = vec![
                Ok(ntex::util::Bytes::from_static(b"alpha:")),
                Ok(ntex::util::Bytes::from_static(b"beta:")),
                Ok(ntex::util::Bytes::from_static(b"gamma")),
            ];
            let put_resp = client
                .request(Method::PUT, format!("https://localhost:{port}/echo-put"))
                .send_stream(stream::iter(put_chunks))
                .await
                .expect("h2 streamed PUT");
            let put_ver = put_resp.version();
            let put_status = put_resp.status().as_u16();
            let put_cl = put_resp
                .headers()
                .get("x-had-content-length")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let put_body = put_resp.body().await.expect("read PUT response").to_vec();

            (
                post_ver,
                post_status,
                post_cl,
                post_body,
                put_ver,
                put_status,
                put_cl,
                put_body,
            )
        })
        .await;

    assert_eq!(post_ver, Version::HTTP_2);
    assert_eq!(post_status, 200);
    assert_eq!(post_cl, "0", "POST should omit Content-Length");
    assert_eq!(post_body, b"chunk-one-chunk-two-chunk-three");

    assert_eq!(put_ver, Version::HTTP_2);
    assert_eq!(put_status, 200);
    assert_eq!(put_cl, "0", "PUT should omit Content-Length");
    assert_eq!(put_body, b"alpha:beta:gamma");

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn h2_streamed_body_exceeding_body_limit_returns_413_incrementally() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    server
        .post(
            &ctx,
            "/limited",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let body = req.bytes().await?;
                    Ok(Some(HttpResponseData::text(
                        200,
                        format!("len={}", body.len()),
                    )))
                })
            }),
            RouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)),
        )
        .unwrap();

    let emitted_chunks = Arc::new(AtomicUsize::new(0));
    let emitted_for_client = Arc::clone(&emitted_chunks);

    let (version, status) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
        // 64 chunks * 512 bytes = 32 KiB >> 1024 byte BodyLimit.
        let body_stream = Box::pin(stream::unfold(0usize, move |idx| {
            let counter = Arc::clone(&emitted_for_client);
            async move {
                if idx >= 64 {
                    return None;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let chunk = ntex::util::Bytes::from(vec![b'x'; 512]);
                Some((Ok::<_, std::io::Error>(chunk), idx + 1))
            }
        }));

        let resp = client
            .request(Method::POST, format!("https://localhost:{port}/limited"))
            .send_stream(body_stream)
            .await
            .expect("h2 oversized streamed POST should return HTTP 413 response");
        (resp.version(), resp.status().as_u16())
    })
    .await;

    assert_eq!(version, Version::HTTP_2);
    assert_eq!(status, 413);
    assert!(
        emitted_chunks.load(Ordering::SeqCst) >= 3,
        "at least 3 chunks (1536 bytes > 1024) must have been sent to trigger 413"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn h2_bodyless_get_with_end_stream_succeeds_cleanly() {
    let mat = generate_localhost_cert();
    let ctx = Context::new();
    let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start TLS server");
    let port = server.port();

    server
        .get(
            &ctx,
            "/ping",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let body = req.bytes().await?;
                    assert!(body.is_empty(), "bodyless H2 GET must have empty body");
                    Ok(Some(HttpResponseData::text(200, "pong-h2")))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let (version, status, body) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
        let resp = client
            .request(Method::GET, format!("https://localhost:{port}/ping"))
            .send()
            .await
            .expect("h2 GET");
        let ver = resp.version();
        let status = resp.status().as_u16();
        let body = resp.body().await.expect("read GET body").to_vec();
        (ver, status, body)
    })
    .await;

    assert_eq!(version, Version::HTTP_2);
    assert_eq!(status, 200);
    assert_eq!(body, b"pong-h2");

    ctx.fiber().dispose().await.unwrap();
}
