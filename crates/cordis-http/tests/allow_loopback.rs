#![cfg(not(target_arch = "wasm32"))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_http::{
    FetchInit, HttpErrorCode, HttpHeaders, HttpTransport, NtexHttpTransport, ProxyDescriptor,
    RedirectMode, RequestBody, RequestConfig, SocksDnsMode, SocksProxyDescriptor, SocksVersion,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const SSRF_PREFIX: &str = "SSRF blocked:";

fn make_fetch_init(
    proxy: Option<ProxyDescriptor>,
    pinned_addrs: Option<Vec<SocketAddr>>,
    block_private_ips: bool,
    allow_loopback: bool,
) -> FetchInit {
    FetchInit {
        method: "GET".to_owned(),
        headers: HttpHeaders::new(),
        body: RequestBody::Empty,
        keep_alive: Some(true),
        redirect: RedirectMode::Manual,
        max_redirects: None,
        connect_timeout: Some(2_000),
        headers_timeout: Some(2_000),
        body_timeout: None,
        signal: None,
        proxy,
        pinned_addrs,
        block_private_ips,
        allow_loopback,
        tls: None,
    }
}

async fn spawn_keep_alive_ok_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let _ = n;
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_mock_forward_proxy() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits_c = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let _ = n;
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\nproxied";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, hits, handle)
}

async fn spawn_mock_socks5_proxy() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let hits_c = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(hdr[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err() {
                    return;
                }
                let target_host = match req_hdr[3] {
                    0x01 => {
                        let mut octets = [0u8; 4];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(octets).to_string()
                    }
                    0x03 => {
                        let mut len_b = [0u8; 1];
                        if client.read_exact(&mut len_b).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; usize::from(len_b[0])];
                        if client.read_exact(&mut dom).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&dom).into_owned()
                    }
                    0x04 => {
                        let mut octets = [0u8; 16];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(octets).to_string()
                    }
                    _ => return,
                };
                let mut port_b = [0u8; 2];
                if client.read_exact(&mut port_b).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_b);
                let target_str = format!("{target_host}:{port}");
                let Ok(mut upstream) = TcpStream::connect(&target_str).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, hits, handle)
}

#[test]
fn request_config_allow_loopback_defaults_false_and_builder_sets_true() {
    let default_cfg = RequestConfig::new();
    assert!(!default_cfg.block_private_ips);
    assert!(!default_cfg.allow_loopback);

    let cfg = RequestConfig::new()
        .block_private_ips(true)
        .allow_loopback(true);
    assert!(cfg.block_private_ips);
    assert!(cfg.allow_loopback);
}

#[tokio::test]
async fn direct_allow_loopback_permits_loopback_blocks_private_and_isolates_pools() {
    let (addr, server_handle) = spawn_keep_alive_ok_server().await;
    let transport = NtexHttpTransport::with_workers(1);
    let loopback_url = Url::parse(&format!("http://127.0.0.1:{}/probe", addr.port())).unwrap();
    let pinned_url = Url::parse(&format!(
        "http://loopback.cordis.invalid:{}/probe",
        addr.port()
    ))
    .unwrap();

    // 1. Unpinned block_private_ips=true + allow_loopback=true succeeds on 127.0.0.1.
    let resp = transport
        .fetch(
            loopback_url.clone(),
            make_fetch_init(None, None, true, true),
            None,
        )
        .await
        .expect("unpinned allow_loopback=true must permit 127.0.0.1");
    assert_eq!(resp.text().await.unwrap(), "ok");

    // 2. Strict unpinned request (allow_loopback=false) to the exact same URL MUST fail closed
    //    and not reuse any keep-alive socket from step 1.
    let strict_err = transport
        .fetch(
            loopback_url.clone(),
            make_fetch_init(None, None, true, false),
            None,
        )
        .await
        .expect_err("strict unpinned request must fail closed on 127.0.0.1");
    assert_eq!(strict_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(strict_err.message().contains(SSRF_PREFIX));

    // 3. Pinned block_private_ips=true + allow_loopback=true succeeds on 127.0.0.1.
    let pinned_resp = transport
        .fetch(
            pinned_url.clone(),
            make_fetch_init(None, Some(vec![addr]), true, true),
            None,
        )
        .await
        .expect("pinned allow_loopback=true must permit 127.0.0.1");
    assert_eq!(pinned_resp.text().await.unwrap(), "ok");

    // 4. Strict pinned request (allow_loopback=false) with the exact same URL & pinned_addrs
    //    MUST NOT share the pinned pool entry and must fail closed.
    let strict_pinned_err = transport
        .fetch(
            pinned_url.clone(),
            make_fetch_init(None, Some(vec![addr]), true, false),
            None,
        )
        .await
        .expect_err("strict pinned request must fail closed on 127.0.0.1");
    assert_eq!(strict_pinned_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(strict_pinned_err.message().contains(SSRF_PREFIX));

    // 5. Private, metadata, and IPv6 transition targets stay blocked even with allow_loopback=true.
    for blocked_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/secret",
        "http://[::ffff:127.0.0.1]:80/secret",
        "http://[fec0::1]:80/secret",
    ] {
        let err = transport
            .fetch(
                Url::parse(blocked_url).unwrap(),
                make_fetch_init(None, None, true, true),
                None,
            )
            .await
            .expect_err("non-native-loopback private target must fail closed");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains(SSRF_PREFIX));
    }

    let pinned_meta: SocketAddr = "169.254.169.254:80".parse().unwrap();
    let pinned_meta_err = transport
        .fetch(
            pinned_url,
            make_fetch_init(None, Some(vec![pinned_meta]), true, true),
            None,
        )
        .await
        .expect_err("pinned metadata IP must fail closed even with allow_loopback=true");
    assert_eq!(pinned_meta_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(pinned_meta_err.message().contains(SSRF_PREFIX));

    transport.close();
    server_handle.abort();
}

#[tokio::test]
async fn proxied_allow_loopback_permits_loopback_blocks_private_and_isolates_pools() {
    let (target_addr, target_handle) = spawn_keep_alive_ok_server().await;
    let (fwd_addr, fwd_hits, fwd_handle) = spawn_mock_forward_proxy().await;
    let (socks_addr, socks_hits, socks_handle) = spawn_mock_socks5_proxy().await;

    let fwd_proxy = ProxyDescriptor::Http {
        url: format!("http://127.0.0.1:{}", fwd_addr.port()),
    };
    let socks_proxy = ProxyDescriptor::Socks(SocksProxyDescriptor {
        version: SocksVersion::V5,
        host: "127.0.0.1".to_owned(),
        port: socks_addr.port(),
        dns: SocksDnsMode::Remote,
        username: None,
        password: None,
        timeout: Some(2_000),
    });

    let transport = NtexHttpTransport::with_workers(1);
    let loopback_url =
        Url::parse(&format!("http://127.0.0.1:{}/probe", target_addr.port())).unwrap();
    let pinned_url = Url::parse(&format!(
        "http://loopback-proxy.cordis.invalid:{}/probe",
        target_addr.port()
    ))
    .unwrap();

    // 1. Forward proxy: allow_loopback=true succeeds (unpinned & pinned), strict fails closed.
    let fwd_unpinned = transport
        .fetch(
            loopback_url.clone(),
            make_fetch_init(Some(fwd_proxy.clone()), None, true, true),
            None,
        )
        .await
        .expect("unpinned forward proxy allow_loopback=true must succeed");
    assert_eq!(fwd_unpinned.text().await.unwrap(), "proxied");

    let fwd_pinned = transport
        .fetch(
            pinned_url.clone(),
            make_fetch_init(Some(fwd_proxy.clone()), Some(vec![target_addr]), true, true),
            None,
        )
        .await
        .expect("pinned forward proxy allow_loopback=true must succeed");
    assert_eq!(fwd_pinned.text().await.unwrap(), "proxied");
    assert_eq!(fwd_hits.load(Ordering::SeqCst), 2);

    // Strict forward proxy to 127.0.0.1 and allow_loopback=true to private IP must fail closed before dialing proxy.
    for (url, allow_lb) in [
        (loopback_url.as_str(), false),
        ("http://169.254.169.254/latest/meta-data/", true),
        ("http://10.0.0.1/secret", true),
    ] {
        let err = transport
            .fetch(
                Url::parse(url).unwrap(),
                make_fetch_init(Some(fwd_proxy.clone()), None, true, allow_lb),
                None,
            )
            .await
            .expect_err("blocked forward proxy request must fail closed");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains(SSRF_PREFIX));
    }
    assert_eq!(
        fwd_hits.load(Ordering::SeqCst),
        2,
        "blocked forward proxy requests must not dial proxy"
    );

    // 2. SOCKS5 proxy: allow_loopback=true succeeds (unpinned & pinned), strict fails closed & does not reuse pool.
    let socks_unpinned = transport
        .fetch(
            loopback_url.clone(),
            make_fetch_init(Some(socks_proxy.clone()), None, true, true),
            None,
        )
        .await
        .expect("unpinned SOCKS5 allow_loopback=true must succeed");
    assert_eq!(socks_unpinned.text().await.unwrap(), "ok");

    let socks_pinned = transport
        .fetch(
            pinned_url,
            make_fetch_init(
                Some(socks_proxy.clone()),
                Some(vec![target_addr]),
                true,
                true,
            ),
            None,
        )
        .await
        .expect("pinned SOCKS5 allow_loopback=true must succeed");
    assert_eq!(socks_pinned.text().await.unwrap(), "ok");
    assert_eq!(socks_hits.load(Ordering::SeqCst), 2);

    for (url, allow_lb) in [
        (loopback_url.as_str(), false),
        ("http://169.254.169.254/latest/meta-data/", true),
        ("http://[::ffff:127.0.0.1]:80/secret", true),
    ] {
        let err = transport
            .fetch(
                Url::parse(url).unwrap(),
                make_fetch_init(Some(socks_proxy.clone()), None, true, allow_lb),
                None,
            )
            .await
            .expect_err("blocked SOCKS5 request must fail closed");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains(SSRF_PREFIX));
    }
    assert_eq!(
        socks_hits.load(Ordering::SeqCst),
        2,
        "blocked SOCKS5 requests must not dial proxy"
    );

    transport.close();
    target_handle.abort();
    fwd_handle.abort();
    socks_handle.abort();
}
