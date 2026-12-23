#![forbid(unsafe_code)]
#![cfg(all(not(target_arch = "wasm32"), feature = "tls"))]

use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{
    AbortController, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport,
    build_rustls_client_config, pq_crypto_provider,
};
use ntex::SharedCfg;
use ntex::http::{HttpServiceConfig, StatusCode, Version};
use ntex::tls::Rustls;
use ntex::tls::server::TlsServerConfig;
use ntex::tls::x509::Identity;
use ntex::util::Bytes as NtexBytes;
use ntex::web::{self, App, HttpRequest, HttpResponse as NtexHttpResponse};
use rustls::ClientConnection;
use rustls::pki_types::ServerName;
use tokio::sync::{Barrier, Notify};

// ECDSA P-256 test PKI (valid 2020-01-01 to 2120-01-01; SAN: localhost, 127.0.0.1)
const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBkTCCATegAwIBAgICEAAwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
HjEcMBoGA1UEAwwTQ29yZGlzIFRlc3QgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABFdmQXCTd3l16drTeHdSRKE24rBTmO6psqyxTIskyTIU8zR98eO/
vaZkIqt/Q4zVRmJsqsWlZ+tOm46vCu5/ZEOjYzBhMA8GA1UdEwEB/wQFMAMBAf8w
DgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBSSPp0vDhRAtmTOz/Dkx0Ea0sPDsjAf
BgNVHSMEGDAWgBSSPp0vDhRAtmTOz/Dkx0Ea0sPDsjAKBggqhkjOPQQDAgNIADBF
AiANIIBnlwLeBl7hsKDYR3KJvDLR8cgtqOhPpuzldFDJ3AIhANLWOKl9UrNIPKYK
wL/EuADw1qAxPMgGn8+QO60Kwsnu
-----END CERTIFICATE-----
";

const TEST_SERVER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBtTCCAVqgAwIBAgICEAEwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
FDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
gr6T+CCV/Uaz6nGSZZGY5NuZ1pezXWRhslpRj6qt4bkWqPhi6eFfKBkJ3AnV802g
zO6sBTk8CB340ZuCrSg/t6OBjzCBjDAJBgNVHRMEAjAAMA4GA1UdDwEB/wQEAwIH
gDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8A
AAEwHQYDVR0OBBYEFP8xKw7EfjD+enx6KXwqVx8/eBlLMB8GA1UdIwQYMBaAFJI+
nS8OFEC2ZM7P8OTHQRrSw8OyMAoGCCqGSM49BAMCA0kAMEYCIQDV2rfOxhZdx9wS
tdqLaM6DnHrJUnHda0Hy5+VNE4OfyQIhAN5+ckcdIlOT9cAlRyCkgkT7TdOlFs+1
vMEhMH/hWubw
-----END CERTIFICATE-----
";

const TEST_SERVER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGCb3MLXVALgGgvfO
54QBfHWwe1/V27lR6Y74AN5AiyihRANCAASCvpP4IJX9RrPqcZJlkZjk25nWl7Nd
ZGGyWlGPqq3huRao+GLp4V8oGQncCdXzTaDM7qwFOTwIHfjRm4KtKD+3
-----END PRIVATE KEY-----
";

fn version_label(v: Version) -> &'static str {
    match v {
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "UNKNOWN",
    }
}

struct ServerState {
    barrier: Arc<Barrier>,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    slow_started: Arc<Notify>,
    slow_release: Arc<Notify>,
}

struct TestTlsServer {
    port: u16,
    state: Arc<ServerState>,
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<JoinHandle<()>>,
}

impl TestTlsServer {
    fn spawn(alpn: Vec<Vec<u8>>, barrier_size: usize) -> Self {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(ServerState {
            barrier: Arc::new(Barrier::new(barrier_size)),
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            slow_started: Arc::new(Notify::new()),
            slow_release: Arc::new(Notify::new()),
        });

        let provider = pq_crypto_provider(false);
        let identity = Identity::from_pem_with_provider(
            TEST_SERVER_CERT_PEM.as_bytes(),
            TEST_SERVER_KEY_PEM.as_bytes(),
            Arc::clone(&provider),
        )
        .expect("build server TLS identity");
        let tls_cfg = TlsServerConfig::new(identity)
            .rustls_provider(provider)
            .alpn(alpn);

        let (tx, rx) = std::sync::mpsc::channel();
        let st_srv = Arc::clone(&state);

        let thread = std::thread::Builder::new()
            .name("cordis-h2-test-server".into())
            .spawn(move || {
                ntex::rt::System::new("cordis-h2-test-server", ntex::rt::DefaultRuntime).block_on(
                    async move {
                        let scfg =
                            SharedCfg::new("cordis-h2-test-server").add(HttpServiceConfig::new());
                        let builder = web::HttpServer::new(async move |_| {
                            let st = Arc::clone(&st_srv);
                            App::new().default_service(web::to(
                                move |req: HttpRequest, body: NtexBytes| {
                                    handle_request(Arc::clone(&st), req, body)
                                },
                            ))
                        })
                        .workers(1)
                        .disable_signals();

                        let srv = builder
                            .listen_tls(listener, &tls_cfg, Rustls, scfg)
                            .expect("listen_tls")
                            .run();
                        let _ = tx.send((srv.clone(), ntex::rt::System::current()));
                        let _ = srv.await;
                    },
                );
            })
            .expect("spawn test TLS server thread");

        let (server, system) = rx.recv().expect("receive server handle");
        Self {
            port,
            state,
            server,
            system,
            thread: Some(thread),
        }
    }

    async fn shutdown(mut self) {
        self.state.slow_release.notify_waiters();
        let _ = self.server.stop(false).await;
        self.system.stop();
        if let Some(t) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = t.join();
            })
            .await;
        }
    }
}

impl Drop for TestTlsServer {
    fn drop(&mut self) {
        self.state.slow_release.notify_waiters();
        drop(self.server.stop(false));
        self.system.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

async fn handle_request(
    state: Arc<ServerState>,
    req: HttpRequest,
    body: NtexBytes,
) -> NtexHttpResponse {
    let proto = version_label(req.version());
    let path = req.path();

    match path {
        "/version" => NtexHttpResponse::Ok().header("x-proto", proto).body(proto),
        "/echo" => {
            let client_hdr = req
                .headers()
                .get("x-client-header")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let body_str = String::from_utf8_lossy(&body);
            NtexHttpResponse::Ok()
                .header("x-proto", proto)
                .body(format!("proto={proto};hdr={client_hdr};body={body_str}"))
        }
        "/barrier" => {
            let cur = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            state.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
            state.barrier.wait().await;
            let peak = state.peak_in_flight.load(Ordering::SeqCst);
            state.in_flight.fetch_sub(1, Ordering::SeqCst);
            let query = req.query_string();
            NtexHttpResponse::Ok()
                .header("x-proto", proto)
                .body(format!("proto={proto};query={query};peak={peak}"))
        }
        "/slow" => {
            state.slow_started.notify_one();
            let _ =
                tokio::time::timeout(Duration::from_secs(10), state.slow_release.notified()).await;
            NtexHttpResponse::Ok()
                .header("x-proto", proto)
                .body("slow-done")
        }
        "/status/404" => NtexHttpResponse::builder(StatusCode::NOT_FOUND)
            .header("x-proto", proto)
            .body("missing"),
        "/status/500" => NtexHttpResponse::builder(StatusCode::INTERNAL_SERVER_ERROR)
            .header("x-proto", proto)
            .body("boom"),
        _ => NtexHttpResponse::NotFound()
            .header("x-proto", proto)
            .body("unknown"),
    }
}

fn test_client_tls() -> HttpTlsConfig {
    HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
}

fn make_http(ctx: &Context, workers: usize, tls: HttpTlsConfig) -> Http {
    let transport = Arc::new(
        NtexHttpTransport::with_workers_pool_limit_and_tls(workers, 16, tls)
            .expect("build NtexHttpTransport"),
    );
    Http::register_with(ctx, HttpConfig::default(), Arc::new(Fs::new()), transport)
        .expect("register Http")
}

#[tokio::test]
async fn h2_alpn_negotiation_and_request_response_roundtrip() {
    let srv = TestTlsServer::spawn(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 1);
    let tls = test_client_tls();

    // 1. Direct rustls handshake confirms `h2` ALPN is negotiated against the server.
    let rustls_cfg =
        build_rustls_client_config(&tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap();
    let port = srv.port;
    let negotiated_alpn = tokio::task::spawn_blocking(move || {
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut conn = ClientConnection::new(rustls_cfg, server_name).unwrap();
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.complete_io(&mut tcp).expect("TLS/H2 ALPN handshake");
        conn.alpn_protocol().map(|p| p.to_vec())
    })
    .await
    .unwrap();
    assert_eq!(negotiated_alpn.as_deref(), Some(b"h2".as_slice()));

    // 2. End-to-end GET and POST through Http + NtexHttpTransport over negotiated HTTP/2.
    let ctx = Context::new();
    let http = make_http(&ctx, 1, tls);

    let get_resp = http
        .get(format!("https://127.0.0.1:{}/version", srv.port))
        .send()
        .await
        .expect("H2 GET /version");
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.headers.get("x-proto"), Some("HTTP/2.0"));
    assert_eq!(get_resp.text().await.unwrap(), "HTTP/2.0");

    let post_resp = http
        .post(format!("https://127.0.0.1:{}/echo", srv.port))
        .header("x-client-header", "cordis-h2")
        .body("hello-http2-payload")
        .send()
        .await
        .expect("H2 POST /echo");
    assert_eq!(post_resp.status, 200);
    assert_eq!(post_resp.headers.get("x-proto"), Some("HTTP/2.0"));
    assert_eq!(
        post_resp.text().await.unwrap(),
        "proto=HTTP/2.0;hdr=cordis-h2;body=hello-http2-payload"
    );

    ctx.fiber().dispose().await.unwrap();
    srv.shutdown().await;
}

#[tokio::test]
async fn h2_multiplexed_concurrent_requests_over_single_worker() {
    const CONCURRENCY: usize = 4;
    let srv = TestTlsServer::spawn(vec![b"h2".to_vec()], CONCURRENCY);
    let ctx = Context::new();
    let http = make_http(&ctx, 1, test_client_tls());

    // All 4 requests must be in-flight simultaneously on the server to pass the Barrier(4).
    let futs = (0..CONCURRENCY).map(|i| {
        let http = http.clone();
        let url = format!("https://127.0.0.1:{}/barrier?id={i}", srv.port);
        async move {
            let resp = http
                .get(url)
                .timeout(5_000)
                .send()
                .await
                .unwrap_or_else(|e| panic!("H2 multiplexed request {i} failed: {e}"));
            assert_eq!(resp.status, 200);
            assert_eq!(resp.headers.get("x-proto"), Some("HTTP/2.0"));
            let text = resp.text().await.unwrap();
            (i, text)
        }
    });

    let results = futures_util::future::join_all(futs).await;
    for (i, text) in results {
        assert!(
            text.starts_with(&format!("proto=HTTP/2.0;query=id={i};")),
            "unexpected H2 barrier response for {i}: {text}"
        );
    }
    assert!(
        srv.state.peak_in_flight.load(Ordering::SeqCst) >= CONCURRENCY,
        "expected at least {CONCURRENCY} concurrent in-flight H2 streams"
    );

    ctx.fiber().dispose().await.unwrap();
    srv.shutdown().await;
}

#[tokio::test]
async fn h2_error_handling_cancellation_and_timeout() {
    let srv = TestTlsServer::spawn(vec![b"h2".to_vec()], 1);
    let ctx = Context::new();
    let http = make_http(&ctx, 1, test_client_tls());

    // 1. 404 and 500 error responses over H2.
    let err404 = http
        .get(format!("https://127.0.0.1:{}/status/404", srv.port))
        .send()
        .await
        .expect("H2 404 response")
        .error_for_status()
        .expect_err("404 must produce StatusError");
    assert_eq!(err404.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err404.status(), Some(404));

    let err500 = http
        .get(format!("https://127.0.0.1:{}/status/500", srv.port))
        .send()
        .await
        .expect("H2 500 response")
        .error_for_status()
        .expect_err("500 must produce StatusError");
    assert_eq!(err500.code(), Some(HttpErrorCode::StatusError));
    assert_eq!(err500.status(), Some(500));

    // 2. Deterministic stream cancellation via AbortController once the server starts handling /slow.
    let ctrl = AbortController::new();
    let sig = ctrl.signal();
    let started = Arc::clone(&srv.state.slow_started);
    let abort_task = tokio::spawn(async move {
        started.notified().await;
        ctrl.abort("cancel-h2-stream");
    });

    let cancel_err = http
        .get(format!("https://127.0.0.1:{}/slow", srv.port))
        .signal(sig)
        .send()
        .await
        .expect_err("aborted H2 request must return Aborted");
    abort_task.await.unwrap();
    assert_eq!(cancel_err.code(), Some(HttpErrorCode::Aborted));
    assert!(cancel_err.message().contains("cancel-h2-stream"));

    // 3. Subsequent H2 request on the same client succeeds cleanly after stream cancellation.
    let after_cancel = http
        .get(format!("https://127.0.0.1:{}/version", srv.port))
        .send()
        .await
        .expect("H2 client must recover after cancelled stream");
    assert_eq!(after_cancel.status, 200);
    assert_eq!(after_cancel.headers.get("x-proto"), Some("HTTP/2.0"));
    assert_eq!(after_cancel.text().await.unwrap(), "HTTP/2.0");

    // 4. Request timeout over H2.
    let timeout_err = http
        .get(format!("https://127.0.0.1:{}/slow", srv.port))
        .timeout(150)
        .send()
        .await
        .expect_err("slow H2 request must time out");
    assert_eq!(timeout_err.code(), Some(HttpErrorCode::Timeout));

    ctx.fiber().dispose().await.unwrap();
    srv.shutdown().await;
}

#[tokio::test]
async fn h2_client_falls_back_to_http11_when_server_only_offers_http11() {
    let srv = TestTlsServer::spawn(vec![b"http/1.1".to_vec()], 1);
    let ctx = Context::new();
    // NtexHttpTransport advertises ["h2", "http/1.1"] and must cleanly negotiate HTTP/1.1.
    let http = make_http(&ctx, 1, test_client_tls());

    let get_resp = http
        .get(format!("https://127.0.0.1:{}/version", srv.port))
        .send()
        .await
        .expect("HTTP/1.1 fallback GET");
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.headers.get("x-proto"), Some("HTTP/1.1"));
    assert_eq!(get_resp.text().await.unwrap(), "HTTP/1.1");

    let post_resp = http
        .post(format!("https://127.0.0.1:{}/echo", srv.port))
        .header("x-client-header", "fallback-h1")
        .body("fallback-body")
        .send()
        .await
        .expect("HTTP/1.1 fallback POST");
    assert_eq!(post_resp.status, 200);
    assert_eq!(post_resp.headers.get("x-proto"), Some("HTTP/1.1"));
    assert_eq!(
        post_resp.text().await.unwrap(),
        "proto=HTTP/1.1;hdr=fallback-h1;body=fallback-body"
    );

    ctx.fiber().dispose().await.unwrap();
    srv.shutdown().await;
}
