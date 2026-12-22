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
    CertificateDer::pem_reader_iter(&mut reader)
        .next()
        .unwrap()
        .unwrap()
        .as_ref()
        .to_vec()
}

pub fn mtls_config_a() -> HttpTlsConfig {
    HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
        .with_client_identity_pem(
            TEST_CLIENT_A_CERT_PEM.as_bytes(),
            TEST_CLIENT_A_KEY_PEM.as_bytes(),
        )
}

pub fn mtls_config_b() -> HttpTlsConfig {
    HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
        .with_client_identity_pem(
            TEST_CLIENT_B_CERT_PEM.as_bytes(),
            TEST_CLIENT_B_KEY_PEM.as_bytes(),
        )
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
    let server_certs: Vec<_> = CertificateDer::pem_reader_iter(&mut cert_reader)
        .map(|r| r.unwrap())
        .collect();
    let mut key_reader = Cursor::new(TEST_SERVER_KEY_PEM.as_bytes());
    let server_key = PrivateKeyDer::from_pem_reader(&mut key_reader).unwrap();

    let versions: &[&'static rustls::SupportedProtocolVersion] = match kex_mode {
        ServerKexMode::PqOnly => &[&rustls::version::TLS13],
        ServerKexMode::Hybrid | ServerKexMode::ClassicalOnly => {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        }
    };

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .unwrap();

    let mut cfg = if require_client_auth {
        let mut ca_reader = Cursor::new(TEST_CA_CERT_PEM.as_bytes());
        let mut client_roots = RootCertStore::empty();
        for cert in CertificateDer::pem_reader_iter(&mut ca_reader) {
            client_roots.add(cert.unwrap()).unwrap();
        }
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::clone(&provider),
        )
        .build()
        .expect("build mTLS client verifier");
        builder
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certs, server_key)
            .unwrap()
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap()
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
pub async fn spawn_tls_server(
    require_client_auth: bool,
    kex_mode: ServerKexMode,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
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

                    let id =
                        *conn_id.get_or_insert_with(|| counter.fetch_add(1, Ordering::SeqCst) + 1);
                    let client_label = identify_client_label(stream.conn.peer_certificates());

                    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    buf.drain(..header_end + 4);

                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    let wants_close = head.lines().any(|line| {
                        let Some((k, v)) = line.split_once(':') else {
                            return false;
                        };
                        k.eq_ignore_ascii_case("connection")
                            && v.to_ascii_lowercase().contains("close")
                    });

                    let resp = if path == "/redirect" {
                        "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_owned()
                    } else if path == "/flaky" && flaky.fetch_add(1, Ordering::SeqCst) == 0 {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nretry".to_owned()
                    } else {
                        let body = format!("conn={id}:client={client_label}:path={path}");
                        let conn_hdr = if wants_close { "close" } else { "keep-alive" };
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{body}",
                            body.len()
                        )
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
