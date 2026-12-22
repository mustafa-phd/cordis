#![cfg(not(target_arch = "wasm32"))]

use std::io::{Cursor, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{
    ClientIdentity, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, NtexHttpTransport,
    RequestConfig, WsMessage, build_rustls_client_config, from_postcard_bytes, pq_crypto_provider,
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

/// Pure-Rust SHA-1 (RFC 3174) for computing `Sec-WebSocket-Accept` in tests without extra crates.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn ws_accept_key(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + 36);
    combined.push_str(client_key.trim());
    combined.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1_digest(combined.as_bytes()))
}

/// Spawns a local mTLS HTTP/1.1 + WebSocket echo server backed by `rustls` with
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
                let header_end = loop {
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

                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let ws_key = head.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                });

                if let Some(key) = ws_key {
                    let accept = ws_accept_key(&key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
                        return;
                    }

                    // Read one masked client text frame and echo it back with `mtls-wss:` prefix.
                    let mut frame_hdr = [0u8; 2];
                    if stream.read_exact(&mut frame_hdr).is_err() {
                        return;
                    }
                    let masked = (frame_hdr[1] & 0x80) != 0;
                    let len = (frame_hdr[1] & 0x7F) as usize;
                    let mut mask = [0u8; 4];
                    if masked && stream.read_exact(&mut mask).is_err() {
                        return;
                    }
                    let mut payload = vec![0u8; len];
                    if stream.read_exact(&mut payload).is_err() {
                        return;
                    }
                    if masked {
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= mask[i % 4];
                        }
                    }
                    let text = String::from_utf8_lossy(&payload);
                    let reply = format!("mtls-wss:{text}");
                    let reply_bytes = reply.as_bytes();
                    let mut out = Vec::with_capacity(2 + reply_bytes.len());
                    out.push(0x81);
                    out.push(reply_bytes.len() as u8);
                    out.extend_from_slice(reply_bytes);
                    let _ = stream.write_all(&out);
                    let _ = stream.flush();
                } else {
                    let body = format!("mtls-ok:certs={peer_certs}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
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
async fn mtls_https_and_wss_succeed_with_pem_bundle_and_der_identities() {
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

        // 2. WSS handshake + message echo
        let ws = http
            .ws(&format!("wss://localhost:{port}/ws/{label}"), None)
            .unwrap_or_else(|e| panic!("WSS open failed for {label}: {e}"));
        ws.ready()
            .await
            .unwrap_or_else(|e| panic!("WSS mTLS handshake failed for {label}: {e}"));
        ws.send(WsMessage::Text(label.to_owned())).unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(3), ws.recv())
            .await
            .expect("timeout waiting for WSS echo")
            .expect("WSS stream closed")
            .expect("WSS recv error");
        assert_eq!(echoed, WsMessage::Text(format!("mtls-wss:{label}")));
        ws.close(1000, "done");

        ctx.fiber().dispose().await.unwrap();
    }

    assert_eq!(authed_count.load(Ordering::SeqCst), 8);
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

        let ws = http
            .ws(&format!("wss://localhost:{port}/ws-no-id"), None)
            .unwrap();
        assert!(
            ws.ready().await.is_err(),
            "WSS without client cert must be rejected by mTLS server"
        );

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

        let ws = http
            .ws(&format!("wss://localhost:{port}/ws-untrusted"), None)
            .unwrap();
        assert!(
            ws.ready().await.is_err(),
            "WSS with untrusted client cert must be rejected"
        );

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

    // 2. End-to-end HTTPS + WSS via NtexHttpTransport with strict PQ mTLS.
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

    let ws = http
        .ws(&format!("wss://localhost:{port}/pq-ws"), None)
        .expect("open strict PQ mTLS WSS");
    ws.ready().await.expect("strict PQ mTLS WSS handshake");
    ws.send(WsMessage::Text("pq-ok".to_owned())).unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(3), ws.recv())
        .await
        .expect("timeout waiting for PQ WSS echo")
        .expect("WSS closed")
        .expect("WSS recv error");
    assert_eq!(echoed, WsMessage::Text("mtls-wss:pq-ok".to_owned()));
    ws.close(1000, "done");

    ctx.fiber().dispose().await.unwrap();
    assert!(authed_count.load(Ordering::SeqCst) >= 2);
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
