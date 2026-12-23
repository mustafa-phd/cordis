#![cfg(all(not(target_arch = "wasm32"), feature = "tls"))]

use std::io::{Cursor, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{
    ClientIdentity, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport,
    RequestConfig, build_rustls_client_config, from_postcard_bytes, pq_crypto_provider,
    to_postcard_bytes, validate_http_config,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};
use tokio::net::TcpListener;

// ECDSA P-256 test PKI (valid 2020-01-01 to 2120-01-01)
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

const TEST_CLIENT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnzCCAUWgAwIBAgICEAIwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
HTEbMBkGA1UEAwwSY29yZGlzLW10bHMtY2xpZW50MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q
sq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+KNyMHAwCQYDVR0TBAIwADAOBgNVHQ8B
Af8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFLvd5u099Jpe
RZr8nPtleqqhAb3SMB8GA1UdIwQYMBaAFJI+nS8OFEC2ZM7P8OTHQRrSw8OyMAoG
CCqGSM49BAMCA0gAMEUCIQCpjXYc5Rt9K3B7lpYIQHVqMLlVJEZ7yBh5p6/ryKAV
PQIgAnRUDPYiLIvvFKTZZ+ljj9uwjSH7exunGe69KYgKgAw=
-----END CERTIFICATE-----
";

const TEST_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo
nGmZiEJoGx6gIwZ8chNFe3+3uDmhRANCAAS+QoozAEkgcOqLix34I9Mjy6WZr4V5
bwnMdMX2KuGPBB9WdU2379CyrcWdManEjodK7c3xACaVveQZ0QpcTcP4
-----END PRIVATE KEY-----
";

const TEST_CLIENT_SEC1_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIAtcF2IW5+4nfl8L6JxpmYhCaBseoCMGfHITRXt/t7g5oAoGCCqGSM49
AwEHoUQDQgAEvkKKMwBJIHDqi4sd+CPTI8ulma+FeW8JzHTF9irhjwQfVnVNt+/Q
sq3FnTGpxI6HSu3N8QAmlb3kGdEKXE3D+A==
-----END EC PRIVATE KEY-----
";

const TEST_UNTRUSTED_CLIENT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBpDCCAUqgAwIBAgICIAEwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFVudHJ1c3RlZCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
IjEgMB4GA1UEAwwXY29yZGlzLXVudHJ1c3RlZC1jbGllbnQwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARmPhegqCUOoswgywfMrk9HkCoM8Am9sxlsHs7YUQ7B/KwU
iydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9oo3IwcDAJBgNVHRMEAjAAMA4G
A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQUGGua
Gr1z3kycQ7awpFdxFs7qWFgwHwYDVR0jBBgwFoAUGB6rt1Zc4+6+sqmFXgBgtfLL
W3YwCgYIKoZIzj0EAwIDSAAwRQIgNJknesUsNkUY9DFfgOvUQIvlF3lT9FWbYIrH
QEs4qDkCIQDYlvRzg/Jk/1z3BoL/0ug0R9Hz8BlusM8Bx5zW4xvFJA==
-----END CERTIFICATE-----
";

const TEST_UNTRUSTED_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdcC5e1rsj83QSA8q
moNEHtqgT2KACeEmmu5NmSgVbTKhRANCAARmPhegqCUOoswgywfMrk9HkCoM8Am9
sxlsHs7YUQ7B/KwUiydeuoi/buOSEfbpdhmVlKFH40HaIjcS/FAnHR9o
-----END PRIVATE KEY-----
";

fn build_mtls_server_config(require_pq_kex: bool) -> Arc<ServerConfig> {
    let mut ca_reader = Cursor::new(TEST_CA_CERT_PEM.as_bytes());
    let mut client_roots = RootCertStore::empty();
    for cert in CertificateDer::pem_reader_iter(&mut ca_reader) {
        client_roots.add(cert.unwrap()).unwrap();
    }

    let provider = pq_crypto_provider(require_pq_kex);
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .expect("build mTLS client verifier");

    let mut cert_reader = Cursor::new(TEST_SERVER_CERT_PEM.as_bytes());
    let server_certs: Vec<_> = CertificateDer::pem_reader_iter(&mut cert_reader)
        .map(|r| r.unwrap())
        .collect();
    let mut key_reader = Cursor::new(TEST_SERVER_KEY_PEM.as_bytes());
    let server_key = PrivateKeyDer::from_pem_reader(&mut key_reader).unwrap();

    let versions: &[&'static rustls::SupportedProtocolVersion] = if require_pq_kex {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

/// Spawns a local mTLS HTTP/1.1 server backed by `rustls` with
/// `WebPkiClientVerifier` (client auth required).
async fn spawn_mtls_server(
    require_pq_kex: bool,
) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let server_cfg = build_mtls_server_config(require_pq_kex);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let authed_count = Arc::new(AtomicUsize::new(0));
    let authed_srv = Arc::clone(&authed_count);

    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&server_cfg);
            let counter = Arc::clone(&authed_srv);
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
                let _header_end = loop {
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };

                let peer_certs = stream
                    .conn
                    .peer_certificates()
                    .map(|c| c.len())
                    .unwrap_or(0);
                if peer_certs == 0 {
                    return;
                }
                counter.fetch_add(1, Ordering::SeqCst);

                let body = format!("mtls-ok:certs={peer_certs}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    (port, authed_count, task)
}

fn client_cert_der_bytes() -> Vec<u8> {
    let mut reader = Cursor::new(TEST_CLIENT_CERT_PEM.as_bytes());
    CertificateDer::pem_reader_iter(&mut reader)
        .next()
        .unwrap()
        .unwrap()
        .as_ref()
        .to_vec()
}

fn client_pkcs8_key_der_bytes() -> Vec<u8> {
    let mut reader = Cursor::new(TEST_CLIENT_KEY_PEM.as_bytes());
    PrivateKeyDer::from_pem_reader(&mut reader)
        .unwrap()
        .secret_der()
        .to_vec()
}

fn client_sec1_key_der_bytes() -> Vec<u8> {
    let mut reader = Cursor::new(TEST_CLIENT_SEC1_KEY_PEM.as_bytes());
    PrivateKeyDer::from_pem_reader(&mut reader)
        .unwrap()
        .secret_der()
        .to_vec()
}

fn make_http_with_tls(ctx: &Context, tls: HttpTlsConfig) -> Http {
    let transport = Arc::new(NtexHttpTransport::with_tls_config(tls).expect("build transport"));
    Http::register_with(ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap()
}

#[tokio::test]
async fn mtls_https_succeeds_with_pem_bundle_and_der_identities() {
    let (port, authed_count, server_task) = spawn_mtls_server(false).await;

    let mut combined_pem = Vec::new();
    combined_pem.extend_from_slice(TEST_CLIENT_CERT_PEM.as_bytes());
    combined_pem.extend_from_slice(TEST_CLIENT_KEY_PEM.as_bytes());

    let cases: Vec<(&str, HttpTlsConfig)> = vec![
        (
            "separate-pem",
            HttpTlsConfig::new()
                .with_webpki_roots(false)
                .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
                .with_client_identity_pem(
                    TEST_CLIENT_CERT_PEM.as_bytes(),
                    TEST_CLIENT_KEY_PEM.as_bytes(),
                ),
        ),
        (
            "pem-bundle",
            HttpTlsConfig::new()
                .with_webpki_roots(false)
                .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
                .with_client_identity_pem_bundle(combined_pem),
        ),
        (
            "der-pkcs8",
            HttpTlsConfig::new()
                .with_webpki_roots(false)
                .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
                .with_client_identity_der(
                    vec![client_cert_der_bytes()],
                    client_pkcs8_key_der_bytes(),
                ),
        ),
        (
            "der-sec1",
            HttpTlsConfig::new()
                .with_webpki_roots(false)
                .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
                .with_client_identity_der(
                    vec![client_cert_der_bytes()],
                    client_sec1_key_der_bytes(),
                ),
        ),
    ];

    for (label, tls_cfg) in cases {
        let ctx = Context::new();
        let http = make_http_with_tls(&ctx, tls_cfg);

        // 1. HTTPS GET
        let resp = http
            .request(
                &format!("https://localhost:{port}/mtls/{label}"),
                RequestConfig::new(),
            )
            .await
            .unwrap_or_else(|e| panic!("HTTPS mTLS failed for {label}: {e}"));
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text().await.unwrap(), "mtls-ok:certs=1");

        ctx.fiber().dispose().await.unwrap();
    }

    assert_eq!(authed_count.load(Ordering::SeqCst), 4);
    server_task.abort();
}

#[tokio::test]
async fn mtls_server_rejects_missing_and_untrusted_client_identities() {
    let (port, authed_count, server_task) = spawn_mtls_server(false).await;

    // 1. No client identity
    {
        let ctx = Context::new();
        let tls_no_id = HttpTlsConfig::new()
            .with_webpki_roots(false)
            .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
        let http = make_http_with_tls(&ctx, tls_no_id);

        let err = http
            .request(
                &format!("https://localhost:{port}/no-id"),
                RequestConfig::new().timeout(3_000),
            )
            .await
            .expect_err("HTTPS without client cert must be rejected by mTLS server");
        assert_ne!(err.code(), Some(HttpErrorCode::ConfigError));

        ctx.fiber().dispose().await.unwrap();
    }

    // 2. Untrusted client certificate (signed by a different CA)
    {
        let ctx = Context::new();
        let tls_untrusted = HttpTlsConfig::new()
            .with_webpki_roots(false)
            .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
            .with_client_identity_pem(
                TEST_UNTRUSTED_CLIENT_CERT_PEM.as_bytes(),
                TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes(),
            );
        let http = make_http_with_tls(&ctx, tls_untrusted);

        let err = http
            .request(
                &format!("https://localhost:{port}/untrusted"),
                RequestConfig::new().timeout(3_000),
            )
            .await
            .expect_err("HTTPS with untrusted client cert must be rejected");
        assert_ne!(err.code(), Some(HttpErrorCode::ConfigError));

        ctx.fiber().dispose().await.unwrap();
    }

    assert_eq!(authed_count.load(Ordering::SeqCst), 0);
    server_task.abort();
}

#[tokio::test]
async fn mtls_preserves_strict_pq_x25519mlkem768_key_exchange() {
    let (port, authed_count, server_task) = spawn_mtls_server(true).await;

    let strict_mtls = HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
        .with_require_pq_kex(true)
        .with_client_identity_pem(
            TEST_CLIENT_CERT_PEM.as_bytes(),
            TEST_CLIENT_KEY_PEM.as_bytes(),
        );

    // 1. Direct rustls handshake confirms TLS 1.3 + X25519MLKEM768 negotiation with client auth.
    let rustls_cfg =
        build_rustls_client_config(&strict_mtls, vec![b"http/1.1".to_vec()]).expect("client tls");
    let (proto, kex_name) = tokio::task::spawn_blocking(move || {
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut conn = ClientConnection::new(rustls_cfg, server_name).unwrap();
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.complete_io(&mut tcp).expect("PQ mTLS handshake");
        let proto = conn.protocol_version();
        let kex_name = conn
            .negotiated_key_exchange_group()
            .expect("negotiated key exchange group")
            .name();
        (proto, kex_name)
    })
    .await
    .unwrap();
    assert_eq!(proto, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(kex_name, NamedGroup::X25519MLKEM768);

    // 2. End-to-end HTTPS via NtexHttpTransport with strict PQ mTLS.
    let ctx = Context::new();
    let http = make_http_with_tls(&ctx, strict_mtls);

    let resp = http
        .request(
            &format!("https://localhost:{port}/pq-mtls"),
            RequestConfig::new(),
        )
        .await
        .expect("strict PQ mTLS HTTPS GET");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "mtls-ok:certs=1");

    ctx.fiber().dispose().await.unwrap();
    assert!(authed_count.load(Ordering::SeqCst) >= 1);
    server_task.abort();
}

#[test]
fn mtls_validation_and_builder_reject_invalid_and_mismatched_credentials() {
    let invalid_cases: Vec<(&str, ClientIdentity)> = vec![
        (
            "empty-pem-cert",
            ClientIdentity::from_pem(Vec::<u8>::new(), TEST_CLIENT_KEY_PEM.as_bytes()),
        ),
        (
            "empty-pem-key",
            ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), Vec::<u8>::new()),
        ),
        (
            "invalid-pem-cert",
            ClientIdentity::from_pem(b"not-a-cert".to_vec(), TEST_CLIENT_KEY_PEM.as_bytes()),
        ),
        (
            "invalid-pem-key",
            ClientIdentity::from_pem(TEST_CLIENT_CERT_PEM.as_bytes(), b"not-a-key".to_vec()),
        ),
        ("empty-pem-bundle", ClientIdentity::from_pem_bundle(vec![])),
        (
            "pem-bundle-missing-key",
            ClientIdentity::from_pem_bundle(TEST_CLIENT_CERT_PEM.as_bytes()),
        ),
        (
            "pem-bundle-missing-cert",
            ClientIdentity::from_pem_bundle(TEST_CLIENT_KEY_PEM.as_bytes()),
        ),
        (
            "empty-der-chain",
            ClientIdentity::from_der(vec![], client_pkcs8_key_der_bytes()),
        ),
        (
            "empty-der-cert-entry",
            ClientIdentity::from_der(vec![vec![]], client_pkcs8_key_der_bytes()),
        ),
        (
            "empty-der-key",
            ClientIdentity::from_der(vec![client_cert_der_bytes()], vec![]),
        ),
        (
            "invalid-der-cert",
            ClientIdentity::from_der(vec![vec![0xFF, 0x00]], client_pkcs8_key_der_bytes()),
        ),
        (
            "invalid-der-key",
            ClientIdentity::from_der(vec![client_cert_der_bytes()], vec![0xFF, 0x00, 0x01]),
        ),
        (
            "mismatched-cert-and-key",
            ClientIdentity::from_pem(
                TEST_CLIENT_CERT_PEM.as_bytes(),
                TEST_UNTRUSTED_CLIENT_KEY_PEM.as_bytes(),
            ),
        ),
    ];

    for (label, identity) in invalid_cases {
        let tls_cfg = HttpTlsConfig::new()
            .with_webpki_roots(false)
            .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
            .with_client_identity(identity);

        // 1. validate_http_config rejects it
        let http_cfg = HttpConfig::default().with_tls(tls_cfg.clone());
        assert!(
            validate_http_config(&http_cfg).is_err(),
            "validate_http_config must reject {label}"
        );

        // 2. build_rustls_client_config returns HttpErrorCode::ConfigError
        let err = build_rustls_client_config(&tls_cfg, vec![b"http/1.1".to_vec()])
            .expect_err(&format!("build_rustls_client_config must reject {label}"));
        assert_eq!(
            err.code(),
            Some(HttpErrorCode::ConfigError),
            "expected ConfigError for {label}, got: {err}"
        );

        // 3. NtexHttpTransport::with_tls_config returns HttpErrorCode::ConfigError
        let transport_err = NtexHttpTransport::with_tls_config(tls_cfg.clone())
            .err()
            .unwrap_or_else(|| panic!("with_tls_config must reject {label}"));
        assert_eq!(transport_err.code(), Some(HttpErrorCode::ConfigError));

        // 4. Http::register fails
        let ctx = Context::new();
        let reg_err = Http::register(&ctx, http_cfg)
            .err()
            .unwrap_or_else(|| panic!("Http::register must reject {label}"));
        assert!(
            !reg_err.to_string().is_empty(),
            "Http::register must return descriptive error for {label}"
        );
    }
}

#[test]
fn mtls_debug_redacts_real_private_keys_and_postcard_roundtrips() {
    let key_marker = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC1wXYhbn7id+Xwvo";
    let mut bundle = Vec::new();
    bundle.extend_from_slice(TEST_CLIENT_CERT_PEM.as_bytes());
    bundle.extend_from_slice(TEST_CLIENT_KEY_PEM.as_bytes());

    let der_key = client_pkcs8_key_der_bytes();

    let configs = [
        HttpTlsConfig::new().with_client_identity_pem(
            TEST_CLIENT_CERT_PEM.as_bytes(),
            TEST_CLIENT_KEY_PEM.as_bytes(),
        ),
        HttpTlsConfig::new().with_client_identity_pem_bundle(bundle),
        HttpTlsConfig::new().with_client_identity_der(vec![client_cert_der_bytes()], der_key),
    ];

    for cfg in &configs {
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"), "missing [REDACTED]: {dbg}");
        assert!(
            !dbg.contains(key_marker),
            "private key material leaked in Debug output: {dbg}"
        );
        assert!(
            !dbg.contains("BEGIN PRIVATE KEY"),
            "PEM private key header leaked in Debug output: {dbg}"
        );

        let encoded = to_postcard_bytes(cfg).unwrap();
        let decoded: HttpTlsConfig = from_postcard_bytes(&encoded).unwrap();
        assert_eq!(&decoded, cfg);
    }
}
