#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[cfg(not(feature = "tls"))]
mod tls_disabled {
    use std::sync::Arc;

    use cordis_core::Context;
    use cordis_http::{
        FetchInit, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, HttpTransport,
        NtexHttpTransport, RequestConfig, validate_http_config,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use url::Url;

    #[test]
    fn with_tls_config_returns_config_error() {
        let err = match NtexHttpTransport::with_tls_config(HttpTlsConfig::default()) {
            Ok(_) => panic!("expected config error when tls feature is disabled"),
            Err(e) => e,
        };
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains("tls"));
    }

    #[test]
    fn validate_http_config_rejects_tls_when_disabled() {
        let cfg = HttpConfig::default().with_tls(HttpTlsConfig::default());
        let err = validate_http_config(&cfg).expect_err("expected validation error");
        assert_eq!(err.path, "tls");
        assert!(err.message.contains("tls"));
    }

    #[tokio::test]
    async fn https_request_and_custom_tls_return_config_error() {
        let transport = NtexHttpTransport::with_workers(1);
        let err = transport
            .fetch(
                Url::parse("https://example.com/").unwrap(),
                FetchInit::default(),
            )
            .await
            .expect_err("HTTPS must fail when tls feature is disabled");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

        let init_with_tls = FetchInit {
            tls: Some(Arc::new(HttpTlsConfig::default())),
            ..FetchInit::default()
        };
        let err = transport
            .fetch(Url::parse("http://127.0.0.1:9/").unwrap(), init_with_tls)
            .await
            .expect_err("custom TLS config must fail when tls feature is disabled");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

        let ctx = Context::new();
        let http = Http::register(&ctx, HttpConfig::default()).expect("register plain http");
        let err = http
            .get("https://example.com/")
            .send()
            .await
            .expect_err("Http::get(https://...) must fail when tls feature is disabled");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));

        let err = http
            .request(
                "http://127.0.0.1:9/",
                RequestConfig {
                    config: HttpConfig::default().with_tls(HttpTlsConfig::default()),
                    ..RequestConfig::new()
                },
            )
            .await
            .expect_err("Http::request with custom tls must fail when tls feature is disabled");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    }

    #[tokio::test]
    async fn plain_http_still_succeeds_without_tls_feature() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = b"plain-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
        });

        let ctx = Context::new();
        let http = Http::register(&ctx, HttpConfig::default()).unwrap();
        let resp = http
            .get(format!("http://{addr}/hello"))
            .send()
            .await
            .expect("plain HTTP must succeed without tls");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text().await.unwrap(), "plain-ok");
        server.await.unwrap();
    }
}

#[cfg(not(feature = "compression"))]
mod compression_disabled {
    use cordis_core::Context;
    use cordis_http::{Http, HttpConfig, HttpErrorCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_raw_server(
        content_encoding: Option<&'static str>,
        body: &'static [u8],
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let ce_hdr = content_encoding
                .map(|ce| format!("Content-Encoding: {ce}\r\n"))
                .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\n{ce_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn compressed_response_returns_decode_error_when_compression_disabled() {
        for encoding in ["gzip", "deflate", "br"] {
            let (addr, server) = spawn_raw_server(Some(encoding), b"fake-compressed-bytes").await;
            let ctx = Context::new();
            let http = Http::register(&ctx, HttpConfig::default()).unwrap();
            let err = http
                .get(format!("http://{addr}/compressed"))
                .send()
                .await
                .expect_err("compressed response must fail with decode_error");
            assert_eq!(
                err.code(),
                Some(HttpErrorCode::DecodeError),
                "expected DecodeError for Content-Encoding: {encoding}"
            );
            assert!(err.message().contains("compression"));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn identity_and_uncompressed_and_opt_out_pass_through_without_compression_feature() {
        let (addr, server) = spawn_raw_server(Some("identity"), b"plain-identity").await;
        let ctx = Context::new();
        let http = Http::register(&ctx, HttpConfig::default()).unwrap();
        let resp = http
            .get(format!("http://{addr}/identity"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "plain-identity");
        server.await.unwrap();

        let (addr2, server2) = spawn_raw_server(Some("gzip"), b"raw-gzip-payload").await;
        let resp2 = http
            .get(format!("http://{addr2}/raw"))
            .auto_decompress(false)
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.bytes().await.unwrap().as_ref(), b"raw-gzip-payload");
        server2.await.unwrap();
    }
}
