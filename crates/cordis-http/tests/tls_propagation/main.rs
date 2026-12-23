#![cfg(all(not(target_arch = "wasm32"), feature = "tls"))]

mod server;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{
    ClientIdentity, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport,
    RedirectMode, RequestConfig, RetryConfig, cached_http_rustls_client_config,
    validate_http_config, validated_tls_cache_builds,
};

use server::{
    ServerKexMode, TEST_CA_CERT_PEM, TEST_CLIENT_A_CERT_PEM, TEST_CLIENT_B_KEY_PEM, cert_der,
    mtls_config_a, mtls_config_b, spawn_tls_server,
};

fn req_with_config(cfg: HttpConfig) -> RequestConfig {
    RequestConfig {
        config: cfg,
        ..RequestConfig::new()
    }
}

#[tokio::test]
async fn extended_client_custom_ca_and_mtls_succeeds_while_root_fails() {
    let (addr, _conns, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let port = addr.port();

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::with_workers(2));
    let initial_threads = transport.thread_count();
    let root = Http::register_with(
        &ctx,
        HttpConfig::default(),
        Arc::new(Fs::new()),
        Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>,
    )
    .unwrap();

    // Root client has default WebPKI roots and no mTLS identity -> fails verification.
    let root_err = root
        .request(
            &format!("https://localhost:{port}/root"),
            RequestConfig::new().timeout(3_000),
        )
        .await
        .expect_err("root client must fail verification against custom CA mTLS server");
    assert_ne!(root_err.code(), Some(HttpErrorCode::ConfigError));

    // Extended client with custom CA + mTLS succeeds for HTTPS without spawning extra workers.
    let extended = root.extend(HttpConfig::default().with_tls(mtls_config_a()));

    let resp = extended
        .request(
            &format!("https://localhost:{port}/extended"),
            RequestConfig::new(),
        )
        .await
        .expect("extended client HTTPS mTLS must succeed");
    assert_eq!(resp.status, 200);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("client=client-a:path=/extended"),
        "unexpected body: {body}"
    );

    assert_eq!(
        transport.thread_count(),
        initial_threads,
        "custom TLS overrides must not spawn additional ntex worker threads"
    );

    ctx.fiber().dispose().await.unwrap();
    server_task.abort();
}

#[tokio::test]
async fn context_intercept_and_per_request_override_enforce_pq_and_ca_for_http() {
    let (pq_addr, _, pq_task) = spawn_tls_server(false, ServerKexMode::PqOnly).await;
    let (classical_addr, _, classical_task) =
        spawn_tls_server(false, ServerKexMode::ClassicalOnly).await;

    let root_tls = HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
        .with_require_pq_kex(false);
    let strict_pq_tls = HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
        .with_require_pq_kex(true);

    let ctx = Context::new();
    let root = Http::register(&ctx, HttpConfig::default().with_tls(root_tls)).unwrap();

    // Baseline: root client (require_pq_kex = false) connects to classical-only server.
    let baseline = root
        .request(
            &format!("https://localhost:{}/baseline", classical_addr.port()),
            RequestConfig::new(),
        )
        .await
        .expect("root client must connect to classical-only server");
    assert_eq!(baseline.status, 200);

    // 1. std:http context intercept enforcing strict PQ key exchange.
    let child_ctx = ctx
        .extend()
        .intercept::<Http>(HttpConfig::default().with_tls(strict_pq_tls.clone()));
    let intercepted_http = root.for_context(&child_ctx);

    let pq_resp = intercepted_http
        .request(
            &format!("https://localhost:{}/intercept-pq", pq_addr.port()),
            RequestConfig::new(),
        )
        .await
        .expect("intercepted strict PQ HTTP must succeed against PQ server");
    assert_eq!(pq_resp.status, 200);

    let classical_err = intercepted_http
        .request(
            &format!(
                "https://localhost:{}/intercept-classical",
                classical_addr.port()
            ),
            RequestConfig::new().timeout(3_000),
        )
        .await
        .expect_err("intercepted strict PQ HTTP must reject classical-only server");
    assert_ne!(classical_err.code(), Some(HttpErrorCode::ConfigError));

    // 2. Per-request RequestConfig override enforcing strict PQ key exchange.
    let req_pq_resp = root
        .request(
            &format!("https://localhost:{}/per-req-pq", pq_addr.port()),
            req_with_config(HttpConfig::default().with_tls(strict_pq_tls.clone())),
        )
        .await
        .expect("per-request strict PQ HTTP must succeed against PQ server");
    assert_eq!(req_pq_resp.status, 200);

    assert!(
        root.request(
            &format!(
                "https://localhost:{}/per-req-classical",
                classical_addr.port()
            ),
            req_with_config(HttpConfig::default().with_tls(strict_pq_tls)).timeout(3_000),
        )
        .await
        .is_err(),
        "per-request strict PQ HTTP must reject classical-only server"
    );

    ctx.fiber().dispose().await.unwrap();
    pq_task.abort();
    classical_task.abort();
}

#[tokio::test]
async fn distinct_mtls_identities_never_share_pooled_keep_alive_connections() {
    let (addr, conn_counter, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let port = addr.port();
    let url = format!("https://localhost:{port}/pool");

    let ctx = Context::new();
    // Single worker ensures all requests hit the exact same worker thread and connection pools.
    let transport = Arc::new(NtexHttpTransport::with_workers(1));
    let root = Http::register_with(
        &ctx,
        HttpConfig::default(),
        Arc::new(Fs::new()),
        Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>,
    )
    .unwrap();

    let client_a = root.extend(HttpConfig::default().with_tls(mtls_config_a()));
    let client_b = root.extend(HttpConfig::default().with_tls(mtls_config_b()));

    // 1. Default direct custom-TLS client pool isolation + own keep-alive reuse.
    let a1 = client_a
        .request(&url, RequestConfig::new())
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let b1 = client_b
        .request(&url, RequestConfig::new())
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let a2 = client_a
        .request(&url, RequestConfig::new())
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let b2 = client_b
        .request(&url, RequestConfig::new())
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(a1.contains("client=client-a"), "a1={a1}");
    assert!(b1.contains("client=client-b"), "b1={b1}");
    assert_eq!(a1, a2, "client-a should reuse its own keep-alive socket");
    assert_eq!(b1, b2, "client-b should reuse its own keep-alive socket");
    assert_ne!(
        a1.split(':').next(),
        b1.split(':').next(),
        "client-a and client-b must never share a keep-alive connection: a1={a1}, b1={b1}"
    );
    assert_eq!(conn_counter.load(Ordering::SeqCst), 2);

    // 2. TimeoutClientKey pool isolation (`connect_timeout` set).
    let timeout_cfg = HttpConfig {
        connect_timeout: Some(3_000),
        ..HttpConfig::default()
    };
    let a_to = client_a
        .request(&url, req_with_config(timeout_cfg.clone()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let b_to = client_b
        .request(&url, req_with_config(timeout_cfg))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(a_to.contains("client=client-a"), "a_to={a_to}");
    assert!(b_to.contains("client=client-b"), "b_to={b_to}");
    assert_ne!(a_to.split(':').next(), b_to.split(':').next());

    // 3. PinnedClientKey pool isolation (`pinned_addrs` set).
    let a_pin = client_a
        .request(&url, RequestConfig::new().pinned_addrs(vec![addr]))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let b_pin = client_b
        .request(&url, RequestConfig::new().pinned_addrs(vec![addr]))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(a_pin.contains("client=client-a"), "a_pin={a_pin}");
    assert!(b_pin.contains("client=client-b"), "b_pin={b_pin}");
    assert_ne!(a_pin.split(':').next(), b_pin.split(':').next());

    ctx.fiber().dispose().await.unwrap();
    server_task.abort();
}

#[tokio::test]
async fn invalid_tls_override_fails_closed_for_http() {
    let ctx = Context::new();
    let root = Http::register(&ctx, HttpConfig::default()).unwrap();

    let invalid_configs: Vec<(&str, HttpTlsConfig)> = vec![
        (
            "invalid-pem-ca",
            HttpTlsConfig::new().with_custom_ca_pem(b"not-a-pem-cert".to_vec()),
        ),
        (
            "invalid-pem-client-key",
            HttpTlsConfig::new().with_client_identity_pem(
                TEST_CLIENT_A_CERT_PEM.as_bytes(),
                b"not-a-private-key".to_vec(),
            ),
        ),
        (
            "invalid-der-client-key",
            HttpTlsConfig::new().with_client_identity(ClientIdentity::from_der(
                vec![cert_der(TEST_CLIENT_A_CERT_PEM)],
                vec![0xFF, 0x00, 0x01],
            )),
        ),
        (
            "mismatched-cert-and-key",
            HttpTlsConfig::new().with_client_identity_pem(
                TEST_CLIENT_A_CERT_PEM.as_bytes(),
                TEST_CLIENT_B_KEY_PEM.as_bytes(),
            ),
        ),
    ];

    for (label, bad_tls) in invalid_configs {
        let extended = root.extend(HttpConfig::default().with_tls(bad_tls));

        let http_err = extended
            .request("https://127.0.0.1:1/never-dialed", RequestConfig::new())
            .await
            .expect_err(&format!("HTTP must fail closed for {label}"));
        assert_eq!(
            http_err.code(),
            Some(HttpErrorCode::ConfigError),
            "expected ConfigError for HTTP {label}, got: {http_err}"
        );
    }

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn tls_config_cache_hits_on_repeated_overrides_and_bypasses_root_digest() {
    let (addr, _, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let port = addr.port();

    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::with_workers(2));
    let root = Http::register_with(
        &ctx,
        HttpConfig::default(),
        Arc::new(Fs::new()),
        Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>,
    )
    .unwrap();

    // 1. Explicit override matching root default TLS bypasses cache completely.
    let _ = root
        .request(
            &format!("https://localhost:{port}/root-match"),
            req_with_config(HttpConfig::default().with_tls(HttpTlsConfig::default()))
                .timeout(2_000),
        )
        .await;
    assert_eq!(transport.tls_cache_len(), 0);
    assert_eq!(transport.tls_cache_builds(), 0);
    assert_eq!(transport.tls_cache_hits(), 0);

    // 2. Repeated requests with the same custom HttpTlsConfig build once and hit cache thereafter.
    let client_a = root.extend(HttpConfig::default().with_tls(mtls_config_a()));
    for i in 0..4 {
        let resp = client_a
            .request(
                &format!("https://localhost:{port}/cached-a-{i}"),
                RequestConfig::new(),
            )
            .await
            .expect("cached mTLS A request must succeed");
        assert_eq!(resp.status, 200);
    }
    assert_eq!(transport.tls_cache_len(), 1);
    assert_eq!(transport.tls_cache_builds(), 1);
    assert_eq!(transport.tls_cache_hits(), 3);

    // 3. Distinct custom HttpTlsConfig inserts a second entry and hits on repeat.
    let client_b = root.extend(HttpConfig::default().with_tls(mtls_config_b()));
    for i in 0..2 {
        let resp = client_b
            .request(
                &format!("https://localhost:{port}/cached-b-{i}"),
                RequestConfig::new(),
            )
            .await
            .expect("cached mTLS B request must succeed");
        assert_eq!(resp.status, 200);
    }
    assert_eq!(transport.tls_cache_len(), 2);
    assert_eq!(transport.tls_cache_builds(), 2);
    assert_eq!(transport.tls_cache_hits(), 4);

    ctx.fiber().dispose().await.unwrap();
    server_task.abort();
}

#[tokio::test]
async fn redirects_and_retries_preserve_resolved_tls_override() {
    let (addr, _, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let port = addr.port();

    let ctx = Context::new();
    let root = Http::register(&ctx, HttpConfig::default()).unwrap();
    let extended = root.extend(HttpConfig {
        tls: Some(mtls_config_a()),
        redirect: Some(RedirectMode::Follow),
        retry: Some(RetryConfig {
            max_retries: Some(2),
            delay: Some(10),
            ..RetryConfig::default()
        }),
        ..HttpConfig::default()
    });

    // 1. Redirect preserves custom CA + mTLS identity across hops.
    let redirect_resp = extended
        .request(
            &format!("https://localhost:{port}/redirect"),
            RequestConfig::new(),
        )
        .await
        .expect("redirect with mTLS override must succeed");
    assert_eq!(redirect_resp.status, 200);
    let redirect_body = redirect_resp.text().await.unwrap();
    assert!(
        redirect_body.contains("client=client-a:path=/final"),
        "unexpected redirect body: {redirect_body}"
    );

    // 2. Retry after 503 preserves custom CA + mTLS identity on retry attempt.
    let retry_resp = extended
        .request(
            &format!("https://localhost:{port}/flaky"),
            RequestConfig::new(),
        )
        .await
        .expect("retry with mTLS override must succeed");
    assert_eq!(retry_resp.status, 200);
    let retry_body = retry_resp.text().await.unwrap();
    assert!(
        retry_body.contains("client=client-a:path=/flaky"),
        "unexpected retry body: {retry_body}"
    );

    ctx.fiber().dispose().await.unwrap();
    server_task.abort();
}

#[tokio::test]
async fn shared_validated_tls_cache_builds_once_across_validation_and_requests() {
    let (addr, _, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
    let port = addr.port();
    let url = format!("https://localhost:{port}/shared-cache");

    // Use a unique session_cache_capacity so this config is guaranteed cold in the shared cache.
    let make_unique_mtls = || mtls_config_a().with_session_cache_capacity(777);
    let tls_initial = make_unique_mtls();

    let builds_before = validated_tls_cache_builds();

    // 1. validate_http_config populates the shared validated TLS cache.
    validate_http_config(&HttpConfig::default().with_tls(tls_initial.clone())).unwrap();
    let cached_after_validate = cached_http_rustls_client_config(&tls_initial).unwrap();

    // 2. Repeated Http::request calls with both cloned and freshly constructed identical configs
    //    reuse the exact cached RustlsClientConfig without rebuilding.
    let ctx = Context::new();
    let transport = Arc::new(NtexHttpTransport::with_workers(1));
    let root = Http::register_with(
        &ctx,
        HttpConfig::default(),
        Arc::new(Fs::new()),
        Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>,
    )
    .unwrap();

    let client = root.extend(HttpConfig::default().with_tls(tls_initial.clone()));
    for _ in 0..3 {
        let resp = client.request(&url, RequestConfig::new()).await.unwrap();
        assert_eq!(resp.status, 200);
    }

    // Freshly constructed identical HttpTlsConfig hits the shared cache too.
    let fresh_tls = make_unique_mtls();
    assert_eq!(fresh_tls.digest(), tls_initial.digest());
    let cached_from_fresh = cached_http_rustls_client_config(&fresh_tls).unwrap();
    assert!(Arc::ptr_eq(&cached_after_validate, &cached_from_fresh));

    let fresh_resp = root
        .request(
            &url,
            req_with_config(HttpConfig::default().with_tls(fresh_tls)),
        )
        .await
        .unwrap();
    assert_eq!(fresh_resp.status, 200);

    // At least one build occurred for this unique config, and per-transport telemetry still
    // reflects 1 per-transport miss + 3 hits.
    assert!(validated_tls_cache_builds() > builds_before);
    assert_eq!(transport.tls_cache_len(), 1);
    assert_eq!(transport.tls_cache_builds(), 1);
    assert_eq!(transport.tls_cache_hits(), 3);

    ctx.fiber().dispose().await.unwrap();
    server_task.abort();
}
