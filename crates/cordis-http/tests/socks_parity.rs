#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_http::socks::{
    DEFAULT_SOCKS_PORT, SOCKS_SCHEMES, http_socks_component, register_http_socks,
    resolve_socks_descriptor,
};
use cordis_http::{
    Http, HttpConfig, ProxyDescriptor, RequestConfig, SocksDnsMode, SocksVersion,
    from_postcard_bytes, open_socks_stream, to_postcard_bytes,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

#[test]
fn resolves_all_five_socks_schemes_default_port_and_credentials() {
    assert_eq!(DEFAULT_SOCKS_PORT, 1080);
    assert_eq!(
        SOCKS_SCHEMES,
        &["socks", "socks4", "socks4a", "socks5", "socks5h"]
    );

    let s4 = resolve_socks_descriptor(&Url::parse("socks4://127.0.0.1").unwrap());
    assert_eq!(s4.version, SocksVersion::V4);
    assert_eq!(s4.dns, SocksDnsMode::Local);
    assert_eq!(s4.port, 1080);
    assert_eq!(s4.username, None);
    assert_eq!(s4.password, None);

    let s4a = resolve_socks_descriptor(&Url::parse("socks4a://user%201@127.0.0.1:4145").unwrap());
    assert_eq!(s4a.version, SocksVersion::V4);
    assert_eq!(s4a.dns, SocksDnsMode::Remote);
    assert_eq!(s4a.port, 4145);
    assert_eq!(s4a.username.as_deref(), Some("user 1"));

    let s5 = resolve_socks_descriptor(
        &Url::parse("socks5://alice%40co:p%3Ass@proxy.local:1081").unwrap(),
    );
    assert_eq!(s5.version, SocksVersion::V5);
    assert_eq!(s5.dns, SocksDnsMode::Local);
    assert_eq!(s5.host, "proxy.local");
    assert_eq!(s5.port, 1081);
    assert_eq!(s5.username.as_deref(), Some("alice@co"));
    assert_eq!(s5.password.as_deref(), Some("p:ss"));

    let s5h = resolve_socks_descriptor(&Url::parse("socks5h://127.0.0.1").unwrap());
    assert_eq!(s5h.version, SocksVersion::V5);
    assert_eq!(s5h.dns, SocksDnsMode::Remote);
    assert_eq!(s5h.port, 1080);

    let s_alias = resolve_socks_descriptor(&Url::parse("socks://127.0.0.1").unwrap());
    assert_eq!(s_alias.version, SocksVersion::V5);
    assert_eq!(s_alias.dns, SocksDnsMode::Remote);
    assert_eq!(s_alias.port, 1080);

    // Postcard binary round-trip
    let desc = ProxyDescriptor::Socks(s5);
    let encoded = to_postcard_bytes(&desc).unwrap();
    let decoded: ProxyDescriptor = from_postcard_bytes(&encoded).unwrap();
    assert_eq!(decoded, desc);
}

/// Spawns a local origin HTTP server that echoes the request path.
async fn spawn_origin_http() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                loop {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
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
                    let req_line = head.lines().next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let body = format!("origin:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, task)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SocksConnectRecord {
    version: u8,
    atyp_or_4a: String,
    target_host: String,
    target_port: u16,
    auth: Option<(String, String)>,
}

/// Spawns a mock SOCKS4 / SOCKS4a / SOCKS5 / SOCKS5h server that records handshakes
/// and forwards connections to `redirect_origin_port` on `127.0.0.1`.
async fn spawn_mock_socks_server(
    expected_auth: Option<(String, String)>,
    redirect_origin_port: u16,
) -> (
    u16,
    Arc<std::sync::Mutex<Vec<SocksConnectRecord>>>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let records = Arc::new(std::sync::Mutex::new(Vec::new()));
    let conn_count = Arc::new(AtomicUsize::new(0));
    let records_srv = Arc::clone(&records);
    let conn_srv = Arc::clone(&conn_count);

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let records_srv = Arc::clone(&records_srv);
            let expected_auth = expected_auth.clone();
            conn_srv.fetch_add(1, Ordering::SeqCst);

            tokio::spawn(async move {
                let mut ver = [0u8; 1];
                if client.read_exact(&mut ver).await.is_err() {
                    return;
                }
                match ver[0] {
                    0x04 => {
                        // SOCKS4 / SOCKS4a
                        let mut hdr = [0u8; 7];
                        if client.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        if hdr[0] != 0x01 {
                            return;
                        }
                        let target_port = u16::from_be_bytes([hdr[1], hdr[2]]);
                        let ip = [hdr[3], hdr[4], hdr[5], hdr[6]];
                        // Read NUL-terminated userid
                        let mut userid = Vec::new();
                        loop {
                            let mut b = [0u8; 1];
                            if client.read_exact(&mut b).await.is_err() {
                                return;
                            }
                            if b[0] == 0 {
                                break;
                            }
                            userid.push(b[0]);
                        }
                        let (atyp_or_4a, target_host) =
                            if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
                                let mut domain = Vec::new();
                                loop {
                                    let mut b = [0u8; 1];
                                    if client.read_exact(&mut b).await.is_err() {
                                        return;
                                    }
                                    if b[0] == 0 {
                                        break;
                                    }
                                    domain.push(b[0]);
                                }
                                (
                                    "4a-domain".to_string(),
                                    String::from_utf8_lossy(&domain).into_owned(),
                                )
                            } else {
                                (
                                    "4-ipv4".to_string(),
                                    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                                )
                            };
                        records_srv.lock().unwrap().push(SocksConnectRecord {
                            version: 4,
                            atyp_or_4a,
                            target_host,
                            target_port,
                            auth: if userid.is_empty() {
                                None
                            } else {
                                Some((String::from_utf8_lossy(&userid).into_owned(), String::new()))
                            },
                        });
                        // Grant
                        let _ = client
                            .write_all(&[0x00, 0x5A, 0x00, 0x00, 0, 0, 0, 0])
                            .await;
                    }
                    0x05 => {
                        // SOCKS5 / SOCKS5h
                        let mut nmethods = [0u8; 1];
                        if client.read_exact(&mut nmethods).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; nmethods[0] as usize];
                        if client.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        let mut auth_seen = None;
                        if let Some((exp_u, exp_p)) = expected_auth {
                            if !methods.contains(&0x02) {
                                let _ = client.write_all(&[0x05, 0xFF]).await;
                                return;
                            }
                            let _ = client.write_all(&[0x05, 0x02]).await;
                            let mut sub_hdr = [0u8; 2];
                            if client.read_exact(&mut sub_hdr).await.is_err() {
                                return;
                            }
                            let mut u = vec![0u8; sub_hdr[1] as usize];
                            if client.read_exact(&mut u).await.is_err() {
                                return;
                            }
                            let mut plen = [0u8; 1];
                            if client.read_exact(&mut plen).await.is_err() {
                                return;
                            }
                            let mut p = vec![0u8; plen[0] as usize];
                            if client.read_exact(&mut p).await.is_err() {
                                return;
                            }
                            let u_str = String::from_utf8_lossy(&u).into_owned();
                            let p_str = String::from_utf8_lossy(&p).into_owned();
                            if u_str != exp_u || p_str != exp_p {
                                let _ = client.write_all(&[0x01, 0x01]).await;
                                return;
                            }
                            auth_seen = Some((u_str, p_str));
                            let _ = client.write_all(&[0x01, 0x00]).await;
                        } else {
                            let _ = client.write_all(&[0x05, 0x00]).await;
                        }

                        // CONNECT request
                        let mut req = [0u8; 4];
                        if client.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let (atyp_or_4a, target_host) = match req[3] {
                            0x01 => {
                                let mut ip = [0u8; 4];
                                if client.read_exact(&mut ip).await.is_err() {
                                    return;
                                }
                                (
                                    "5-ipv4".to_string(),
                                    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                                )
                            }
                            0x03 => {
                                let mut dlen = [0u8; 1];
                                if client.read_exact(&mut dlen).await.is_err() {
                                    return;
                                }
                                let mut d = vec![0u8; dlen[0] as usize];
                                if client.read_exact(&mut d).await.is_err() {
                                    return;
                                }
                                (
                                    "5-domain".to_string(),
                                    String::from_utf8_lossy(&d).into_owned(),
                                )
                            }
                            0x04 => {
                                let mut ip6 = [0u8; 16];
                                if client.read_exact(&mut ip6).await.is_err() {
                                    return;
                                }
                                ("5-ipv6".to_string(), "::1".to_string())
                            }
                            _ => return,
                        };
                        let mut pbytes = [0u8; 2];
                        if client.read_exact(&mut pbytes).await.is_err() {
                            return;
                        }
                        let target_port = u16::from_be_bytes(pbytes);
                        records_srv.lock().unwrap().push(SocksConnectRecord {
                            version: 5,
                            atyp_or_4a,
                            target_host,
                            target_port,
                            auth: auth_seen,
                        });
                        // Reply: succeeded
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                    }
                    _ => return,
                }

                if let Ok(mut upstream) =
                    TcpStream::connect(("127.0.0.1", redirect_origin_port)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    (port, records, conn_count, task)
}

#[tokio::test]
async fn live_socks4_socks4a_socks5_socks5h_and_auth() {
    let (origin_port, origin_task) = spawn_origin_http().await;
    let (socks_port, records, _conns, socks_task) =
        spawn_mock_socks_server(None, origin_port).await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _socks_guard = register_http_socks(&ctx).unwrap();

    // 1. socks4 (local DNS / IPv4)
    let url_s4 = format!("http://127.0.0.1:{origin_port}/s4");
    let r = http
        .get(&url_s4)
        .proxy_agent(format!("socks4://127.0.0.1:{socks_port}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r, "origin:/s4");

    // 2. socks4a (remote DNS domain)
    let url_s4a = format!("http://remote4a.test:{origin_port}/s4a");
    let r = http
        .get(&url_s4a)
        .proxy_agent(format!("socks4a://127.0.0.1:{socks_port}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r, "origin:/s4a");

    // 3. socks5 (local DNS / IPv4)
    let url_s5 = format!("http://127.0.0.1:{origin_port}/s5");
    let r = http
        .get(&url_s5)
        .proxy_agent(format!("socks5://127.0.0.1:{socks_port}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r, "origin:/s5");

    // 4. socks5h & socks (remote DNS ATYP=0x03)
    for (scheme, path) in [("socks5h", "/s5h"), ("socks", "/s-alias")] {
        let url_s5h = format!("http://remote5h.test:{origin_port}{path}");
        let r = http
            .get(&url_s5h)
            .proxy_agent(format!("{scheme}://127.0.0.1:{socks_port}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(r, format!("origin:{path}"));
    }

    {
        let recs = records.lock().unwrap();
        assert_eq!(recs.len(), 5);
        assert_eq!(recs[0].version, 4);
        assert_eq!(recs[0].atyp_or_4a, "4-ipv4");
        assert_eq!(recs[1].version, 4);
        assert_eq!(recs[1].atyp_or_4a, "4a-domain");
        assert_eq!(recs[1].target_host, "remote4a.test");
        assert_eq!(recs[2].version, 5);
        assert_eq!(recs[2].atyp_or_4a, "5-ipv4");
        assert_eq!(recs[3].version, 5);
        assert_eq!(recs[3].atyp_or_4a, "5-domain");
        assert_eq!(recs[3].target_host, "remote5h.test");
        assert_eq!(recs[4].version, 5);
        assert_eq!(recs[4].atyp_or_4a, "5-domain");
    }

    // 5. SOCKS5 username/password authentication (success + failure)
    let (auth_port, auth_records, _auth_conns, auth_task) =
        spawn_mock_socks_server(Some(("alice".into(), "secret".into())), origin_port).await;

    let url_ok = format!("http://127.0.0.1:{origin_port}/auth-ok");
    let ok_resp = http
        .get(&url_ok)
        .proxy_agent(format!("socks5://alice:secret@127.0.0.1:{auth_port}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(ok_resp, "origin:/auth-ok");
    assert_eq!(
        auth_records.lock().unwrap()[0].auth,
        Some(("alice".into(), "secret".into()))
    );

    let url_bad = format!("http://127.0.0.1:{origin_port}/auth-bad");
    let bad_err = http
        .get(&url_bad)
        .proxy_agent(format!("socks5://alice:wrong@127.0.0.1:{auth_port}"))
        .send()
        .await
        .unwrap_err();
    assert!(bad_err.to_string().contains("network") || bad_err.status().is_none());

    origin_task.abort();
    socks_task.abort();
    auth_task.abort();
}

#[tokio::test]
async fn component_pooling_20_requests_and_disposal_eviction() {
    let (origin_port, origin_task) = spawn_origin_http().await;
    let (socks_port, _records, conn_count, socks_task) =
        spawn_mock_socks_server(None, origin_port).await;

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Load http_socks_component via cordis-core component system
    let fiber = ctx
        .components()
        .use_component(http_socks_component())
        .unwrap();
    fiber.settle().await;

    let proxy_url = format!("socks5://127.0.0.1:{socks_port}");

    // 20 sequential requests should reuse the pooled connector & keep-alive connection
    for i in 0..20 {
        let url_i = format!("http://127.0.0.1:{origin_port}/req/{i}");
        let body = http
            .get(&url_i)
            .proxy_agent(proxy_url.clone())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, format!("origin:/req/{i}"));
    }
    let total_conns = conn_count.load(Ordering::SeqCst);
    assert!(
        total_conns < 20,
        "expected connection pooling across 20 requests, got {total_conns} TCP connections"
    );

    // Disposing the http-socks plugin fiber unregisters all SOCKS schemes and evicts pool entries
    fiber.dispose().await.unwrap();
    let url_after = format!("http://127.0.0.1:{origin_port}/after-dispose");
    let err = http
        .get(&url_after)
        .proxy_agent(proxy_url)
        .send()
        .await
        .unwrap_err();
    assert!(err.to_string().to_ascii_lowercase().contains("proxy"));

    origin_task.abort();
    socks_task.abort();
}

#[tokio::test]
async fn socks4_and_socks4a_percent_encoded_nul_username_rejected_before_writing() {
    let bytes_received = Arc::new(AtomicUsize::new(0));
    let bytes_srv = Arc::clone(&bytes_received);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let bytes_srv = Arc::clone(&bytes_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await {
                    bytes_srv.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });

    for (raw_url, dest_host) in [
        (
            format!("socks4a://user%00injected.invalid@127.0.0.1:{proxy_port}"),
            "intended.invalid",
        ),
        (
            format!("socks4://user%00trailing@127.0.0.1:{proxy_port}"),
            "127.0.0.1",
        ),
    ] {
        let desc = resolve_socks_descriptor(&Url::parse(&raw_url).unwrap());
        let err = open_socks_stream(&desc, dest_host, 80, Duration::from_secs(3))
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidInput,
            "expected InvalidInput for {raw_url}"
        );
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        bytes_received.load(Ordering::SeqCst),
        0,
        "mock SOCKS proxy must receive zero bytes for NUL-injected URLs"
    );

    proxy_task.abort();
}

#[tokio::test]
async fn registered_socks_proxy_inherits_caller_timeout_below_default_10s() {
    use cordis_http::HttpErrorCode;

    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_port = stalled_listener.local_addr().unwrap().port();
    let stalled_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = stalled_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _keep_open = sock;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();
    let _disp = register_http_socks(&ctx).unwrap();

    let start = std::time::Instant::now();
    let err = http
        .request(
            "http://example.invalid/stalled-socks",
            RequestConfig::new()
                .proxy_agent(format!("socks5h://127.0.0.1:{stalled_port}"))
                .timeout(120),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::Timeout));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "SOCKS handshake via register_http_socks took too long: {:?}",
        start.elapsed()
    );

    stalled_task.abort();
}
