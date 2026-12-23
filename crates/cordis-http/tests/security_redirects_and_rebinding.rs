#![forbid(unsafe_code)]
#![cfg(all(not(target_arch = "wasm32"), feature = "tls"))]

use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_core::Context;
use cordis_fs::Fs;
use cordis_http::{
    CookieStore, DnsCacheConfig, Http, HttpConfig, HttpErrorCode, HttpTlsConfig, MemoryCookieJar,
    NtexHttpTransport, RedirectMode, SSRF_BLOCKED_PREFIX, SsrfDnsCache, SsrfError,
    pq_crypto_provider,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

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

fn parse_http_headers(raw_head: &str) -> (String, HashMap<String, String>) {
    let mut lines = raw_head.lines();
    let path = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    (path, headers)
}

fn build_tls_server_config() -> Arc<ServerConfig> {
    let mut cert_reader = Cursor::new(TEST_SERVER_CERT_PEM.as_bytes());
    let server_certs: Vec<_> = CertificateDer::pem_reader_iter(&mut cert_reader)
        .map(|r| r.unwrap())
        .collect();
    let mut key_reader = Cursor::new(TEST_SERVER_KEY_PEM.as_bytes());
    let server_key = PrivateKeyDer::from_pem_reader(&mut key_reader).unwrap();

    let mut cfg = ServerConfig::builder_with_provider(pq_crypto_provider(false))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(server_certs, server_key)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

type CapturedHeaders = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

async fn spawn_plain_capture_server() -> (u16, CapturedHeaders, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: CapturedHeaders = Arc::new(Mutex::new(Vec::new()));
    let cap_srv = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let parsed = parse_http_headers(&head);
                cap.lock().unwrap().push(parsed);

                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\ndowngraded-ok";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    (port, captured, handle)
}

async fn spawn_tls_redirect_server(
    plain_port: u16,
) -> (u16, CapturedHeaders, tokio::task::JoinHandle<()>) {
    let server_cfg = build_tls_server_config();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: CapturedHeaders = Arc::new(Mutex::new(Vec::new()));
    let cap_srv = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&server_cfg);
            let cap = Arc::clone(&cap_srv);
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
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let (path, headers) = parse_http_headers(&head);
                cap.lock().unwrap().push((path.clone(), headers));

                let location = format!("http://127.0.0.1:{plain_port}/target");
                let resp = if path == "/set-secure-cookie-and-downgrade" {
                    format!(
                        "HTTP/1.1 302 Found\r\nSet-Cookie: secure_sess=top-secret-jar; Secure; Path=/\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    (port, captured, handle)
}

#[tokio::test]
async fn https_to_http_same_host_downgrade_strips_authorization_and_cookie() {
    let (plain_port, plain_captured, plain_srv) = spawn_plain_capture_server().await;
    let (tls_port, tls_captured, tls_srv) = spawn_tls_redirect_server(plain_port).await;

    let tls = HttpTlsConfig::new()
        .with_webpki_roots(false)
        .with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
    let transport = Arc::new(NtexHttpTransport::with_tls_config(tls).expect("build transport"));
    let ctx = Context::new();
    let http =
        Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap();

    // 1. Explicit Authorization and Cookie headers on https://127.0.0.1:<tls_port>/downgrade
    //    redirecting to http://127.0.0.1:<plain_port>/target (same host, scheme downgrade).
    let resp = http
        .get(format!("https://127.0.0.1:{tls_port}/downgrade"))
        .redirect(RedirectMode::Follow)
        .header("authorization", "Bearer super-secret-token")
        .header("cookie", "sid=explicit-secret-cookie")
        .header("x-trace-id", "trace-123")
        .send()
        .await
        .expect("HTTPS->HTTP redirect must complete");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "downgraded-ok");

    {
        let tls_reqs = tls_captured.lock().unwrap();
        assert_eq!(tls_reqs.len(), 1);
        assert_eq!(tls_reqs[0].0, "/downgrade");
        assert_eq!(
            tls_reqs[0].1.get("authorization").map(String::as_str),
            Some("Bearer super-secret-token"),
            "TLS hop must receive Authorization"
        );
        assert_eq!(
            tls_reqs[0].1.get("cookie").map(String::as_str),
            Some("sid=explicit-secret-cookie"),
            "TLS hop must receive Cookie"
        );
        assert_eq!(
            tls_reqs[0].1.get("x-trace-id").map(String::as_str),
            Some("trace-123")
        );
    }

    {
        let plain_reqs = plain_captured.lock().unwrap();
        assert_eq!(plain_reqs.len(), 1);
        assert_eq!(plain_reqs[0].0, "/target");
        assert!(
            !plain_reqs[0].1.contains_key("authorization"),
            "Authorization header MUST be stripped on HTTPS->HTTP same-host downgrade"
        );
        assert!(
            !plain_reqs[0].1.contains_key("cookie"),
            "Cookie header MUST be stripped on HTTPS->HTTP same-host downgrade"
        );
        assert_eq!(
            plain_reqs[0].1.get("x-trace-id").map(String::as_str),
            Some("trace-123"),
            "non-sensitive headers should remain intact"
        );
    }

    // 2. Cookie jar Secure cookie stored on HTTPS hop must also NOT be sent on downgraded HTTP hop.
    let jar = Arc::new(MemoryCookieJar::new());
    let resp2 = http
        .get(format!(
            "https://127.0.0.1:{tls_port}/set-secure-cookie-and-downgrade"
        ))
        .redirect(RedirectMode::Follow)
        .cookie_store(Arc::clone(&jar) as Arc<dyn CookieStore>)
        .send()
        .await
        .expect("HTTPS->HTTP redirect with cookie jar must complete");
    assert_eq!(resp2.status, 200);
    assert_eq!(resp2.text().await.unwrap(), "downgraded-ok");

    let https_url = Url::parse(&format!("https://127.0.0.1:{tls_port}/target")).unwrap();
    assert_eq!(
        jar.cookie_header_for_url(&https_url).as_deref(),
        Some("secure_sess=top-secret-jar"),
        "jar must retain Secure cookie for HTTPS origin"
    );
    {
        let plain_reqs = plain_captured.lock().unwrap();
        assert_eq!(plain_reqs.len(), 2);
        assert!(
            !plain_reqs[1].1.contains_key("cookie"),
            "Secure cookie from jar MUST NOT be sent to downgraded HTTP hop"
        );
    }

    ctx.fiber().dispose().await.unwrap();
    tls_srv.abort();
    plain_srv.abort();
}

#[tokio::test]
async fn ssrf_dns_cache_two_phase_dns_rebinding_rejects_private_and_loopback_after_ttl() {
    let phase = Arc::new(AtomicUsize::new(0));
    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let phase_r = Arc::clone(&phase);
    let calls_r = Arc::clone(&resolve_calls);

    let ttl = Duration::from_millis(40);
    let cache = SsrfDnsCache::with_config_and_resolver(
        DnsCacheConfig { capacity: 16, ttl },
        move |host, _port| {
            assert_eq!(host, "rebind.cordis.test");
            calls_r.fetch_add(1, Ordering::SeqCst);
            match phase_r.load(Ordering::SeqCst) {
                0 => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
                1 => Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
                2 => Ok(vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]),
                _ => Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
            }
        },
    );

    let url = Url::parse("http://rebind.cordis.test:8080/resource").unwrap();

    // Phase 1: resolves to public IP and populates cache.
    let addrs1 = cache
        .resolve_url(&url)
        .await
        .expect("phase 1 public IP resolution must succeed");
    let phase1_inserted = Instant::now();
    assert_eq!(addrs1, vec!["93.184.216.34:8080".parse().unwrap()]);
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

    // Immediate lookup within TTL hits the cache without re-invoking DNS.
    let addrs1_cached = cache
        .resolve_url(&url)
        .await
        .expect("cached phase 1 lookup must succeed");
    assert_eq!(addrs1_cached, addrs1);
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

    // Wait until TTL has strictly expired.
    while Instant::now().saturating_duration_since(phase1_inserted) <= ttl {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Phase 2a: DNS rebinds to loopback 127.0.0.1 -> rejected with SsrfError::BlockedIp.
    phase.store(1, Ordering::SeqCst);
    let err_lb = cache
        .resolve_url(&url)
        .await
        .expect_err("phase 2 rebinding to 127.0.0.1 must be rejected");
    assert_eq!(
        err_lb,
        SsrfError::BlockedIp {
            host: "rebind.cordis.test".to_owned(),
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        }
    );
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 2);

    // Phase 2b: DNS rebinds to metadata 169.254.169.254 -> rejected (blocked IPs are not cached).
    phase.store(2, Ordering::SeqCst);
    let err_meta = cache
        .resolve_url(&url)
        .await
        .expect_err("phase 2 rebinding to metadata IP must be rejected");
    assert_eq!(
        err_meta,
        SsrfError::BlockedIp {
            host: "rebind.cordis.test".to_owned(),
            ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        }
    );
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 3);

    // Phase 2c: DNS rebinds to RFC1918 private 10.0.0.1 -> rejected.
    phase.store(3, Ordering::SeqCst);
    let err_priv = cache
        .resolve_url(&url)
        .await
        .expect_err("phase 2 rebinding to 10.0.0.1 must be rejected");
    assert_eq!(
        err_priv,
        SsrfError::BlockedIp {
            host: "rebind.cordis.test".to_owned(),
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        }
    );
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn end_to_end_http_fetch_rejects_two_phase_dns_rebinding_to_local_listener() {
    // Real local TCP listener representing an internal service that must never be reached.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret",
                )
                .await;
        }
    });

    let phase = Arc::new(AtomicUsize::new(0));
    let phase_r = Arc::clone(&phase);
    let ttl = Duration::from_millis(30);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(
        DnsCacheConfig { capacity: 16, ttl },
        move |_host, _port| match phase_r.load(Ordering::SeqCst) {
            0 => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
            _ => Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        },
    );

    let target_url = format!("http://rebind-e2e.cordis.test:{local_port}/internal");
    let parsed_url = Url::parse(&target_url).unwrap();

    // Phase 1: hostname resolves to public IP and enters SsrfDnsCache.
    let phase1_addrs = dns_cache
        .resolve_url(&parsed_url)
        .await
        .expect("phase 1 resolution to public IP must succeed");
    let phase1_inserted = Instant::now();
    assert_eq!(
        phase1_addrs,
        vec![format!("93.184.216.34:{local_port}").parse().unwrap()]
    );

    let transport = Arc::new(
        NtexHttpTransport::with_workers_pool_limit_tls_and_dns(
            1,
            16,
            HttpTlsConfig::default(),
            dns_cache,
        )
        .expect("build transport with custom SsrfDnsCache"),
    );
    let ctx = Context::new();
    let http =
        Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap();

    // Wait for TTL expiry, then rebind hostname to 127.0.0.1.
    while Instant::now().saturating_duration_since(phase1_inserted) <= ttl {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    phase.store(1, Ordering::SeqCst);

    // Phase 2: real HTTP fetch with block_private_ips(true) must reject before connecting.
    let err = http
        .get(&target_url)
        .block_private_ips(true)
        .send()
        .await
        .expect_err("phase 2 rebinding fetch to 127.0.0.1 must be blocked");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(
        err.message().starts_with(SSRF_BLOCKED_PREFIX),
        "expected SSRF blocked prefix, got: {}",
        err.message()
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "local listener must receive zero connections when DNS rebinding is blocked"
    );

    ctx.fiber().dispose().await.unwrap();
    srv_handle.abort();
}
