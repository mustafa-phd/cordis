pub(crate) mod server {
  use std::io::{Cursor, Read, Write};
  use std::net::SocketAddr;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_http::{HttpTlsConfig, pq_crypto_provider};
  use rustls::crypto::aws_lc_rs::{self, kx_group};
  use rustls::pki_types::pem::PemObject;
  use rustls::pki_types::{CertificateDer, PrivateKeyDer};
  use rustls::server::WebPkiClientVerifier;
  use rustls::{RootCertStore, ServerConfig};
  use tokio::net::TcpListener;

  // ECDSA P-256 test PKI (valid 2020-01-01 to 2120-01-01)
  pub const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpzCCAU2gAwIBAgICEAAwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjApMScwJQYDVQQDDB5Db3JkaXMgVExTIFByb3BhZ2F0aW9uIFRl
c3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARkCdkSxR0x6pBAaVged9M4
7vN6U+RFubBV/FMJpebBpW3sQYdcDAe1RGt9+oU0F6IA3cEVDpcODeiqygjXv1Qh
o2MwYTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU
1Dmu1AE4ar6fLC5GEEAb4cyFOUQwHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSAAwRQIhALl9VJPglpxxd4wz8s4V9phlPB151ggC
8EFj6MVIfIibAiAk/f15I5cxHcuywBUoUijnQkzpHLGcg54yf7W8VjLPQw==
-----END CERTIFICATE-----
";

  const TEST_SERVER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBwDCCAWWgAwIBAgICEAEwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATQ96d0daOogeofcQf+N27Prj4cnpAeU9KSZbQ/PQI6gE/TQpLF
RjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFlo4GPMIGMMAkGA1UdEwQCMAAwDgYD
VR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxv
Y2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUXlTMi82Pjsg30kk+nN4qaLMPjTAwHwYD
VR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb4cyFOUQwCgYIKoZIzj0EAwIDSQAwRgIh
AMONEsRhBzNJK99j5/Rs0q6HAKchfftJ4q2gJRL8KH0qAiEAwYSmWqtY3cicJ2DR
rY8rvfVPeoBrtDYESeCRGmZNGS4=
-----END CERTIFICATE-----
";

  const TEST_SERVER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqk511j6LItg8FgRN
QMp3qN+uZws0wHRs8BsfGLwpF4+hRANCAATQ96d0daOogeofcQf+N27Prj4cnpAe
U9KSZbQ/PQI6gE/TQpLFRjnaBEUo4c+9oBWxKrV1araHdxQA8YvGMCFl
-----END PRIVATE KEY-----
";

  pub const TEST_CLIENT_A_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpzCCAU2gAwIBAgICEAIwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAaMRgwFgYDVQQDDA9jb3JkaXMtY2xpZW50LWEwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+QAyacerU/H8m
0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSycoo3IwcDAJBgNVHRMEAjAA
MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU
ve3gYgVv7I6pyS7Zp8w8TGgxfUUwHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSAAwRQIhANdiVRr6HmYKkj7+9lE52dUeKgETxm+T
tshlGEZ2NYkjAiB0OtKd6NkEkUuzDYNRQ9o5FwgS56mFy/9olkjEcRGkfQ==
-----END CERTIFICATE-----
";

  pub const TEST_CLIENT_A_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcfkOmEp1Tzp3D3lA
Haa1KtrJD1q4u8R+BL5pbP8u526hRANCAAQtEWjOnhKMxKiUoslwajN6RlxBndM+
QAyacerU/H8m0dWIPFzM8bis+eKCVJEDBksePXtP9/V8M3vSKKEOSyco
-----END PRIVATE KEY-----
";

  pub const TEST_CLIENT_B_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBqDCCAU2gAwIBAgICEAMwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweQ29yZGlz
IFRMUyBQcm9wYWdhdGlvbiBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAw
MTAxMDAwMDAwWjAaMRgwFgYDVQQDDA9jb3JkaXMtY2xpZW50LWIwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav833JB+TiTKhkKd
9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyMo3IwcDAJBgNVHRMEAjAA
MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU
owohjGt/778VoW0APR/fg+W8Rx8wHwYDVR0jBBgwFoAU1Dmu1AE4ar6fLC5GEEAb
4cyFOUQwCgYIKoZIzj0EAwIDSQAwRgIhAMl9lYDvPhNwIv9VgrFa2+yJHZv03XSz
PhWrRJw4yrtPAiEAkK7IKg2UPsc9n6GsSznuPZ+lKL+ecTdmbqEL9H/WyWQ=
-----END CERTIFICATE-----
";

  pub const TEST_CLIENT_B_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgob+nsfuGik50Essh
9SJM75M/CPFR1nf+HNlyChh5RaahRANCAAQHi7qDpzIKaqsDdEnbf8SQxwUkav83
3JB+TiTKhkKd9BvZCmxXPWe5Dnm5BIVFbSFiATvW28+yN73QSYJNYsyM
-----END PRIVATE KEY-----
";

  pub fn cert_der(pem: &str) -> Vec<u8> {
    let mut reader = Cursor::new(pem.as_bytes());
    CertificateDer::pem_reader_iter(&mut reader).next().unwrap().unwrap().as_ref().to_vec()
  }

  pub fn mtls_config_a() -> HttpTlsConfig {
    HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_A_KEY_PEM.as_bytes())
  }

  pub fn mtls_config_b() -> HttpTlsConfig {
    HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_client_identity_pem(TEST_CLIENT_B_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())
  }

  #[derive(Clone, Copy)]
  pub enum ServerKexMode {
    Hybrid,
    PqOnly,
    ClassicalOnly,
  }

  fn build_server_config(require_client_auth: bool, kex_mode: ServerKexMode) -> Arc<ServerConfig> {
    let provider = match kex_mode {
      ServerKexMode::Hybrid => pq_crypto_provider(false),
      ServerKexMode::PqOnly => pq_crypto_provider(true),
      ServerKexMode::ClassicalOnly => {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
        Arc::new(p)
      }
    };

    let mut cert_reader = Cursor::new(TEST_SERVER_CERT_PEM.as_bytes());
    let server_certs: Vec<_> = CertificateDer::pem_reader_iter(&mut cert_reader).map(|r| r.unwrap()).collect();
    let mut key_reader = Cursor::new(TEST_SERVER_KEY_PEM.as_bytes());
    let server_key = PrivateKeyDer::from_pem_reader(&mut key_reader).unwrap();

    let versions: &[&'static rustls::SupportedProtocolVersion] = match kex_mode {
      ServerKexMode::PqOnly => &[&rustls::version::TLS13],
      ServerKexMode::Hybrid | ServerKexMode::ClassicalOnly => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider)).with_protocol_versions(versions).unwrap();

    let mut cfg = if require_client_auth {
      let mut ca_reader = Cursor::new(TEST_CA_CERT_PEM.as_bytes());
      let mut client_roots = RootCertStore::empty();
      for cert in CertificateDer::pem_reader_iter(&mut ca_reader) {
        client_roots.add(cert.unwrap()).unwrap();
      }
      let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider)).build().expect("build mTLS client verifier");
      builder.with_client_cert_verifier(client_verifier).with_single_cert(server_certs, server_key).unwrap()
    } else {
      builder.with_no_client_auth().with_single_cert(server_certs, server_key).unwrap()
    };

    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
  }

  fn identify_client_label(peer_certs: Option<&[CertificateDer<'_>]>) -> &'static str {
    let Some(first) = peer_certs.and_then(|c| c.first()) else {
      return "none";
    };
    let a_der = cert_der(TEST_CLIENT_A_CERT_PEM);
    let b_der = cert_der(TEST_CLIENT_B_CERT_PEM);
    if first.as_ref() == a_der.as_slice() {
      "client-a"
    } else if first.as_ref() == b_der.as_slice() {
      "client-b"
    } else {
      "unknown"
    }
  }

  /// Spawns a local TLS/mTLS HTTP/1.1 (keep-alive) server.
  pub async fn spawn_tls_server(require_client_auth: bool, kex_mode: ServerKexMode) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let server_cfg = build_server_config(require_client_auth, kex_mode);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let conn_counter_srv = Arc::clone(&conn_counter);
    let flaky_hits = Arc::new(AtomicUsize::new(0));

    let task = tokio::spawn(async move {
      loop {
        let Ok((tcp, _)) = listener.accept().await else {
          break;
        };
        let cfg = Arc::clone(&server_cfg);
        let counter = Arc::clone(&conn_counter_srv);
        let flaky = Arc::clone(&flaky_hits);
        tokio::task::spawn_blocking(move || {
          let Ok(std_tcp) = tcp.into_std() else {
            return;
          };
          let _ = std_tcp.set_nonblocking(false);
          let _ = std_tcp.set_read_timeout(Some(Duration::from_secs(5)));
          let _ = std_tcp.set_write_timeout(Some(Duration::from_secs(5)));

          let Ok(mut conn) = rustls::ServerConnection::new(cfg) else {
            return;
          };
          let mut tcp_ref = &std_tcp;
          let mut stream = rustls::Stream::new(&mut conn, &mut tcp_ref);

          let mut buf = Vec::new();
          let mut tmp = [0u8; 4096];
          let mut conn_id: Option<usize> = None;

          loop {
            let header_end = loop {
              if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
              }
              match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
              }
            };

            let id = *conn_id.get_or_insert_with(|| counter.fetch_add(1, Ordering::SeqCst) + 1);
            let client_label = identify_client_label(stream.conn.peer_certificates());

            let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            buf.drain(..header_end + 4);

            let path = head.lines().next().and_then(|line| line.split_whitespace().nth(1)).unwrap_or("/").to_owned();
            let wants_close = head.lines().any(|line| {
              let Some((k, v)) = line.split_once(':') else {
                return false;
              };
              k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("close")
            });

            let resp = if path == "/redirect" {
              "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_owned()
            } else if path == "/flaky" && flaky.fetch_add(1, Ordering::SeqCst) == 0 {
              "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry".to_owned()
            } else {
              let body = format!("conn={id}:client={client_label}:path={path}");
              let conn_hdr = if wants_close { "close" } else { "keep-alive" };
              format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{body}", body.len())
            };

            if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
              return;
            }
            if wants_close {
              return;
            }
          }
        });
      }
    });

    (addr, conn_counter, task)
  }
}

use std::sync::Arc;
use std::sync::atomic::Ordering;

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{
  ClientIdentity, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, RedirectMode, RequestConfig, RetryConfig, cached_http_rustls_client_config,
  validate_http_config, validated_tls_cache_builds,
};

use server::{ServerKexMode, TEST_CA_CERT_PEM, TEST_CLIENT_A_CERT_PEM, TEST_CLIENT_B_KEY_PEM, cert_der, mtls_config_a, mtls_config_b, spawn_tls_server};

fn req_with_config(cfg: HttpConfig) -> RequestConfig {
  RequestConfig { config: cfg, ..RequestConfig::new() }
}

#[tokio::test]
async fn extended_client_custom_ca_and_mtls_succeeds_while_root_fails() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (addr, _conns, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let port = addr.port();

  let ctx = Context::new();
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap());
  let initial_threads = transport.thread_count();
  let root = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

  // Root client has default WebPKI roots and no mTLS identity -> fails verification.
  let root_err = root.request(&format!("https://localhost:{port}/root"), RequestConfig::new().timeout(3_000)).await.expect_err("root client must fail verification against custom CA mTLS server");
  assert_ne!(root_err.code(), Some(HttpErrorCode::ConfigError));

  // Extended client with custom CA + mTLS succeeds for HTTPS without spawning extra workers.
  let extended = root.extend(HttpConfig::default().with_tls(mtls_config_a()));

  let resp = extended.request(&format!("https://localhost:{port}/extended"), RequestConfig::new()).await.expect("extended client HTTPS mTLS must succeed");
  assert_eq!(resp.status, 200);
  let body = resp.text().await.unwrap();
  assert!(body.contains("client=client-a:path=/extended"), "unexpected body: {body}");

  assert_eq!(transport.thread_count(), initial_threads, "custom TLS overrides must not spawn additional ntex worker threads");

  ctx.fiber().dispose().await.unwrap();
  server_task.abort();
}

#[tokio::test]
async fn context_intercept_and_per_request_override_enforce_pq_and_ca_for_http() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (pq_addr, _, pq_task) = spawn_tls_server(false, ServerKexMode::PqOnly).await;
  let (classical_addr, _, classical_task) = spawn_tls_server(false, ServerKexMode::ClassicalOnly).await;

  let root_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_require_pq_kex(false);
  let strict_pq_tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes()).with_require_pq_kex(true);

  let ctx = Context::new();
  let root = Http::register(&ctx, HttpConfig::default().with_tls(root_tls)).unwrap();

  // Baseline: root client (require_pq_kex = false) connects to classical-only server.
  let baseline = root.request(&format!("https://localhost:{}/baseline", classical_addr.port()), RequestConfig::new()).await.expect("root client must connect to classical-only server");
  assert_eq!(baseline.status, 200);

  // 1. std:http context intercept enforcing strict PQ key exchange.
  let child_ctx = ctx.extend().intercept::<Http>(HttpConfig::default().with_tls(strict_pq_tls.clone()));
  let intercepted_http = root.for_context(&child_ctx);

  let pq_resp = intercepted_http.request(&format!("https://localhost:{}/intercept-pq", pq_addr.port()), RequestConfig::new()).await.expect("intercepted strict PQ HTTP must succeed against PQ server");
  assert_eq!(pq_resp.status, 200);

  let classical_err = intercepted_http
    .request(&format!("https://localhost:{}/intercept-classical", classical_addr.port()), RequestConfig::new().timeout(3_000))
    .await
    .expect_err("intercepted strict PQ HTTP must reject classical-only server");
  assert_ne!(classical_err.code(), Some(HttpErrorCode::ConfigError));

  // 2. Per-request RequestConfig override enforcing strict PQ key exchange.
  let req_pq_resp = root
    .request(&format!("https://localhost:{}/per-req-pq", pq_addr.port()), req_with_config(HttpConfig::default().with_tls(strict_pq_tls.clone())))
    .await
    .expect("per-request strict PQ HTTP must succeed against PQ server");
  assert_eq!(req_pq_resp.status, 200);

  assert!(
    root.request(&format!("https://localhost:{}/per-req-classical", classical_addr.port()), req_with_config(HttpConfig::default().with_tls(strict_pq_tls)).timeout(3_000),).await.is_err(),
    "per-request strict PQ HTTP must reject classical-only server"
  );

  ctx.fiber().dispose().await.unwrap();
  pq_task.abort();
  classical_task.abort();
}

#[tokio::test]
async fn distinct_mtls_identities_never_share_pooled_keep_alive_connections() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (addr, conn_counter, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let port = addr.port();
  let url = format!("https://localhost:{port}/pool");

  let ctx = Context::new();
  // Single worker ensures all requests hit the exact same worker thread and connection pools.
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let root = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

  let client_a = root.extend(HttpConfig::default().with_tls(mtls_config_a()));
  let client_b = root.extend(HttpConfig::default().with_tls(mtls_config_b()));

  // 1. Default direct custom-TLS client pool isolation + own keep-alive reuse.
  let a1 = client_a.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
  let b1 = client_b.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
  let a2 = client_a.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();
  let b2 = client_b.request(&url, RequestConfig::new()).await.unwrap().text().await.unwrap();

  assert!(a1.contains("client=client-a"), "a1={a1}");
  assert!(b1.contains("client=client-b"), "b1={b1}");
  assert_eq!(a1, a2, "client-a should reuse its own keep-alive socket");
  assert_eq!(b1, b2, "client-b should reuse its own keep-alive socket");
  assert_ne!(a1.split(':').next(), b1.split(':').next(), "client-a and client-b must never share a keep-alive connection: a1={a1}, b1={b1}");
  assert_eq!(conn_counter.load(Ordering::SeqCst), 2);

  // 2. TimeoutClientKey pool isolation (`connect_timeout` set).
  let timeout_cfg = HttpConfig { connect_timeout: Some(3_000), ..HttpConfig::default() };
  let a_to = client_a.request(&url, req_with_config(timeout_cfg.clone())).await.unwrap().text().await.unwrap();
  let b_to = client_b.request(&url, req_with_config(timeout_cfg)).await.unwrap().text().await.unwrap();
  assert!(a_to.contains("client=client-a"), "a_to={a_to}");
  assert!(b_to.contains("client=client-b"), "b_to={b_to}");
  assert_ne!(a_to.split(':').next(), b_to.split(':').next());

  // 3. PinnedClientKey pool isolation (`pinned_addrs` set).
  let a_pin = client_a.request(&url, RequestConfig::new().pinned_addrs(vec![addr])).await.unwrap().text().await.unwrap();
  let b_pin = client_b.request(&url, RequestConfig::new().pinned_addrs(vec![addr])).await.unwrap().text().await.unwrap();
  assert!(a_pin.contains("client=client-a"), "a_pin={a_pin}");
  assert!(b_pin.contains("client=client-b"), "b_pin={b_pin}");
  assert_ne!(a_pin.split(':').next(), b_pin.split(':').next());

  ctx.fiber().dispose().await.unwrap();
  server_task.abort();
}

#[tokio::test]
async fn invalid_tls_override_fails_closed_for_http() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let ctx = Context::new();
  let root = Http::register(&ctx, HttpConfig::default()).unwrap();

  let invalid_configs: Vec<(&str, HttpTlsConfig)> = vec![
    ("invalid-pem-ca", HttpTlsConfig::new().with_custom_ca_pem(b"not-a-pem-cert".to_vec())),
    ("invalid-pem-client-key", HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), b"not-a-private-key".to_vec())),
    ("invalid-der-client-key", HttpTlsConfig::new().with_client_identity(ClientIdentity::from_der(vec![cert_der(TEST_CLIENT_A_CERT_PEM)], vec![0xFF, 0x00, 0x01]))),
    ("mismatched-cert-and-key", HttpTlsConfig::new().with_client_identity_pem(TEST_CLIENT_A_CERT_PEM.as_bytes(), TEST_CLIENT_B_KEY_PEM.as_bytes())),
  ];

  for (label, bad_tls) in invalid_configs {
    let extended = root.extend(HttpConfig::default().with_tls(bad_tls));

    let http_err = extended.request("https://127.0.0.1:1/never-dialed", RequestConfig::new()).await.expect_err(&format!("HTTP must fail closed for {label}"));
    assert_eq!(http_err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for HTTP {label}, got: {http_err}");
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn tls_config_cache_hits_on_repeated_overrides_and_bypasses_root_digest() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (addr, _, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let port = addr.port();

  let ctx = Context::new();
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap());
  let root = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

  // 1. Explicit override matching root default TLS bypasses cache completely.
  let builds_0 = transport.tls_cache_builds();
  let _ = root.request(&format!("https://localhost:{port}/root-match"), req_with_config(HttpConfig::default().with_tls(HttpTlsConfig::default())).timeout(2_000)).await;
  assert_eq!(transport.tls_cache_builds(), builds_0);

  // 2. Repeated requests with the same custom HttpTlsConfig build once and hit cache on explicit overrides.
  let unique_a = mtls_config_a().with_session_cache_capacity(911);
  let builds_before_a = transport.tls_cache_builds();
  let hits_before_a = transport.tls_cache_hits();
  let client_a = root.extend(HttpConfig::default().with_tls(unique_a.clone()));
  for i in 0..4 {
    let resp = client_a.request(&format!("https://localhost:{port}/cached-a-{i}"), RequestConfig::new()).await.expect("cached mTLS A request must succeed");
    assert_eq!(resp.status, 200);
  }
  for i in 0..3 {
    let resp =
      root.request(&format!("https://localhost:{port}/override-a-{i}"), req_with_config(HttpConfig::default().with_tls(unique_a.clone()))).await.expect("override mTLS A request must succeed");
    assert_eq!(resp.status, 200);
  }
  assert!(transport.tls_cache_len() >= 1);
  assert!(transport.tls_cache_builds() > builds_before_a);
  assert!(transport.tls_cache_hits() >= hits_before_a + 3);

  // 3. Distinct custom HttpTlsConfig inserts a second entry and hits on repeat override.
  let unique_b = mtls_config_b().with_session_cache_capacity(912);
  let builds_before_b = transport.tls_cache_builds();
  let hits_before_b = transport.tls_cache_hits();
  let client_b = root.extend(HttpConfig::default().with_tls(unique_b.clone()));
  for i in 0..2 {
    let resp = client_b.request(&format!("https://localhost:{port}/cached-b-{i}"), RequestConfig::new()).await.expect("cached mTLS B request must succeed");
    assert_eq!(resp.status, 200);
  }
  let resp = root.request(&format!("https://localhost:{port}/override-b"), req_with_config(HttpConfig::default().with_tls(unique_b))).await.expect("override mTLS B request must succeed");
  assert_eq!(resp.status, 200);
  assert!(transport.tls_cache_len() >= 2);
  assert!(transport.tls_cache_builds() > builds_before_b);
  assert!(transport.tls_cache_hits() > hits_before_b);

  ctx.fiber().dispose().await.unwrap();
  server_task.abort();
}

#[tokio::test]
async fn redirects_and_retries_preserve_resolved_tls_override() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (addr, _, server_task) = spawn_tls_server(true, ServerKexMode::Hybrid).await;
  let port = addr.port();

  let ctx = Context::new();
  let root = Http::register(&ctx, HttpConfig::default()).unwrap();
  let extended = root.extend(HttpConfig {
    tls: Some(mtls_config_a()),
    redirect: Some(RedirectMode::Follow),
    retry: Some(RetryConfig { max_retries: Some(2), delay: Some(10), ..RetryConfig::default() }),
    ..HttpConfig::default()
  });

  // 1. Redirect preserves custom CA + mTLS identity across hops.
  let redirect_resp = extended.request(&format!("https://localhost:{port}/redirect"), RequestConfig::new()).await.expect("redirect with mTLS override must succeed");
  assert_eq!(redirect_resp.status, 200);
  let redirect_body = redirect_resp.text().await.unwrap();
  assert!(redirect_body.contains("client=client-a:path=/final"), "unexpected redirect body: {redirect_body}");

  // 2. Retry after 503 preserves custom CA + mTLS identity on retry attempt.
  let retry_resp = extended.request(&format!("https://localhost:{port}/flaky"), RequestConfig::new()).await.expect("retry with mTLS override must succeed");
  assert_eq!(retry_resp.status, 200);
  let retry_body = retry_resp.text().await.unwrap();
  assert!(retry_body.contains("client=client-a:path=/flaky"), "unexpected retry body: {retry_body}");

  ctx.fiber().dispose().await.unwrap();
  server_task.abort();
}

#[tokio::test]
async fn shared_validated_tls_cache_builds_once_across_validation_and_requests() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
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
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let root = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>).unwrap();

  let hits_before_reqs = transport.tls_cache_hits();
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

  let fresh_resp = root.request(&url, req_with_config(HttpConfig::default().with_tls(fresh_tls))).await.unwrap();
  assert_eq!(fresh_resp.status, 200);

  // One build occurred during validate_http_config; extend, fresh lookup, and explicit override hit the shared cache while inherited requests reuse pre-resolved TLS directly.
  assert!(validated_tls_cache_builds() > builds_before);
  assert!(transport.tls_cache_len() >= 1);
  assert!(transport.tls_cache_hits() >= hits_before_reqs + 3);

  ctx.fiber().dispose().await.unwrap();
  server_task.abort();
}
