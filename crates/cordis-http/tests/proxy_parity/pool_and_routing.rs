use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_core::Context;
use cordis_http::{
    Http, HttpConfig, HttpProxyScope, LruProxyPool, PROXY_DISPATCHER_CACHE_LIMIT, ProxyDescriptor,
    bypass_proxy, open_http_connect_stream, proxy_cache_key,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

#[test]
fn no_proxy_matching_host_subdomain_port_wildcard_and_ipv6() {
    let rules = vec![
        "example.com".into(),
        ".corp.local".into(),
        "port-only.test:8080".into(),
        "[::1]".into(),
        "[2001:db8::1]:9443".into(),
    ];

    // Exact and subdomain matches
    assert!(bypass_proxy(
        &Url::parse("http://example.com/a").unwrap(),
        &rules
    ));
    assert!(bypass_proxy(
        &Url::parse("https://sub.example.com/a").unwrap(),
        &rules
    ));
    assert!(!bypass_proxy(
        &Url::parse("https://notexample.com/a").unwrap(),
        &rules
    ));
    assert!(bypass_proxy(
        &Url::parse("http://a.corp.local/").unwrap(),
        &rules
    ));
    assert!(bypass_proxy(
        &Url::parse("http://corp.local/").unwrap(),
        &rules
    ));

    // Explicit port matching
    assert!(bypass_proxy(
        &Url::parse("http://port-only.test:8080/").unwrap(),
        &rules
    ));
    assert!(!bypass_proxy(
        &Url::parse("http://port-only.test:9090/").unwrap(),
        &rules
    ));
    assert!(!bypass_proxy(
        &Url::parse("http://port-only.test/").unwrap(),
        &rules
    ));

    // IPv6 bracketed hosts with and without port
    assert!(bypass_proxy(
        &Url::parse("http://[::1]:3000/").unwrap(),
        &rules
    ));
    assert!(bypass_proxy(&Url::parse("http://[::1]/").unwrap(), &rules));
    assert!(bypass_proxy(
        &Url::parse("https://[2001:db8::1]:9443/").unwrap(),
        &rules
    ));
    assert!(!bypass_proxy(
        &Url::parse("https://[2001:db8::1]:443/").unwrap(),
        &rules
    ));

    // Wildcard
    assert!(bypass_proxy(
        &Url::parse("https://anything.invalid/").unwrap(),
        &["*".into()]
    ));
    assert!(!bypass_proxy(
        &Url::parse("https://anything.invalid/").unwrap(),
        &[]
    ));
}

#[test]
fn lru_proxy_pool_capacity_64_reuse_and_scope_eviction() {
    assert_eq!(PROXY_DISPATCHER_CACHE_LIMIT, 64);

    let mut pool: LruProxyPool<usize> = LruProxyPool::new();
    let evicted = Arc::new(AtomicUsize::new(0));
    let scope_a = HttpProxyScope {
        registration_id: 1,
        scheme: "http".into(),
    };
    let scope_b = HttpProxyScope {
        registration_id: 2,
        scheme: "socks5".into(),
    };

    // Insert 64 entries under scope_a
    for i in 0..64 {
        let desc = ProxyDescriptor::Http {
            url: format!("http://127.0.0.1:{}", 10_000 + i),
        };
        let evicted_cb = Arc::clone(&evicted);
        let v = pool
            .get_or_insert_with(
                &desc,
                Some(&scope_a),
                || Ok::<usize, ()>(i),
                move |_| {
                    evicted_cb.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();
        assert_eq!(*v, i);
    }
    assert_eq!(pool.len(), 64);
    assert_eq!(evicted.load(Ordering::SeqCst), 0);

    // Touch entry 0 so entry 1 becomes LRU
    let d0 = ProxyDescriptor::Http {
        url: "http://127.0.0.1:10000".into(),
    };
    let v0 = pool
        .get_or_insert_with(&d0, Some(&scope_a), || Ok::<usize, ()>(999), |_| {})
        .unwrap();
    assert_eq!(*v0, 0);

    // Insert 65th entry under scope_b -> evicts entry 1
    let d64 = ProxyDescriptor::Http {
        url: "http://127.0.0.1:20000".into(),
    };
    let evicted_cb = Arc::clone(&evicted);
    let _ = pool
        .get_or_insert_with(
            &d64,
            Some(&scope_b),
            || Ok::<usize, ()>(64),
            move |val| {
                assert_eq!(val, 1);
                evicted_cb.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();
    assert_eq!(pool.len(), 64);
    assert_eq!(evicted.load(Ordering::SeqCst), 1);

    // Evict scope_a -> leaves only scope_b's 1 entry
    let removed = pool.evict_scope(1, Some("http"));
    assert_eq!(removed.len(), 63);
    assert_eq!(pool.len(), 1);

    // Key normalization check
    let k1 = proxy_cache_key(&d0, Some(&scope_a));
    let k2 = proxy_cache_key(&d0, Some(&scope_b));
    assert_ne!(k1, k2);
}

#[tokio::test]
async fn http_forward_proxy_sends_absolute_form_and_proxy_auth_and_respects_no_proxy() {
    let seen_requests = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
    let seen_srv = Arc::clone(&seen_requests);

    // Spawn mock HTTP forward proxy
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let seen_srv = Arc::clone(&seen_srv);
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
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("").to_string();
                let mut proxy_auth = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("proxy-authorization")
                    {
                        proxy_auth = Some(v.trim().to_string());
                    }
                }
                seen_srv
                    .lock()
                    .unwrap()
                    .push((req_line.clone(), proxy_auth));
                let body = format!("proxied:{req_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Spawn direct origin server for no_proxy bypass check
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_port = direct_listener.local_addr().unwrap().port();
    let direct_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = direct_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let ctx = Context::new();
    let http = Http::register(
        &ctx,
        HttpConfig {
            proxy_agent: Some(format!("http://bob:pw@127.0.0.1:{proxy_port}")),
            no_proxy: Some(vec![format!("127.0.0.1:{direct_port}")]),
            ..HttpConfig::default()
        },
    )
    .unwrap();

    // Proxied plain HTTP request must send absolute-form target and Basic Proxy-Authorization
    let proxied = http
        .get("http://example.invalid/hello?x=1")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(proxied.contains("GET http://example.invalid/hello?x=1 HTTP/1.1"));

    {
        let log = seen_requests.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].0, "GET http://example.invalid/hello?x=1 HTTP/1.1");
        // base64("bob:pw") == "Ym9iOnB3"
        assert_eq!(log[0].1.as_deref(), Some("Basic Ym9iOnB3"));
    }

    // no_proxy target bypasses proxy and hits direct server
    let direct_url = format!("http://127.0.0.1:{direct_port}/bypass");
    let direct = http
        .get(&direct_url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(direct, "direct");
    assert_eq!(seen_requests.lock().unwrap().len(), 1);

    proxy_task.abort();
    direct_task.abort();
}

#[tokio::test]
async fn http_connect_tunnel_handshake_and_bidirectional_relay() {
    // Target echo TCP server behind the CONNECT proxy
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(b"pong:").await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
    });

    // Mock HTTP CONNECT proxy server
    let connect_seen = Arc::new(std::sync::Mutex::new(None::<(String, Option<String>)>));
    let connect_seen_srv = Arc::clone(&connect_seen);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = client.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("").to_string();
        let mut auth = None;
        for l in lines {
            if let Some((k, v)) = l.split_once(':')
                && k.eq_ignore_ascii_case("proxy-authorization")
            {
                auth = Some(v.trim().to_string());
            }
        }
        *connect_seen_srv.lock().unwrap() = Some((req_line.clone(), auth));
        let dest = req_line.split_whitespace().nth(1).unwrap().to_string();
        let mut upstream = TcpStream::connect(&dest).await.unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let seen_reply = tokio::task::spawn_blocking(move || {
        ntex::rt::System::new("test-connect", ntex::rt::DefaultRuntime).block_on(async move {
            let stream = open_http_connect_stream(
                &format!("http://user:pass@127.0.0.1:{proxy_port}"),
                "127.0.0.1",
                target_port,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            stream
                .send(
                    ntex::util::Bytes::from_static(b"ping"),
                    &ntex::codec::BytesCodec,
                )
                .await
                .unwrap();
            stream
                .recv(&ntex::codec::BytesCodec)
                .await
                .unwrap()
                .unwrap()
        })
    })
    .await
    .unwrap();
    assert_eq!(&seen_reply[..], b"pong:ping");

    let seen = connect_seen.lock().unwrap().clone().unwrap();
    assert_eq!(seen.0, format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1"));
    assert_eq!(seen.1.as_deref(), Some("Basic dXNlcjpwYXNz"));

    // Also test 407 Proxy Auth Required error
    let reject_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reject_port = reject_listener.local_addr().unwrap().port();
    let reject_task = tokio::spawn(async move {
        let (mut sock, _) = reject_listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await;
    });
    let err = tokio::task::spawn_blocking(move || {
        ntex::rt::System::new("test-connect-407", ntex::rt::DefaultRuntime).block_on(async move {
            open_http_connect_stream(
                &format!("http://127.0.0.1:{reject_port}"),
                "example.com",
                443,
                Duration::from_secs(5),
            )
            .await
            .map(|_| ())
        })
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(err.to_string().contains("407"));

    proxy_task.abort();
    target_task.abort();
    reject_task.abort();
}

#[tokio::test]
async fn custom_proxy_registration_override_and_disposal() {
    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default()).unwrap();

    // Unregistered scheme fails
    let proxy_agent = "custom://127.0.0.1:9999";
    let err = http
        .get("http://example.invalid/")
        .proxy_agent(proxy_agent)
        .send()
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Unsupported proxy protocol")
            || err.to_string().to_ascii_lowercase().contains("proxy")
    );

    // Register custom scheme
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let guard = http
        .proxy(&["custom"], move |_url| {
            calls_cb.fetch_add(1, Ordering::SeqCst);
            ProxyDescriptor::Http {
                url: format!("http://127.0.0.1:{proxy_port}"),
            }
        })
        .unwrap();

    // First and second requests hit cache (resolver called once)
    let r1 = http
        .get("http://example.invalid/1")
        .proxy_agent(proxy_agent)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let r2 = http
        .get("http://example.invalid/2")
        .proxy_agent(proxy_agent)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r1, "ok");
    assert_eq!(r2, "ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Disposing removes registration and evicts cache
    guard.dispose().await.unwrap();
    let err_after = http
        .get("http://example.invalid/3")
        .proxy_agent(proxy_agent)
        .send()
        .await
        .unwrap_err();
    assert!(err_after.to_string().to_ascii_lowercase().contains("proxy"));

    proxy_task.abort();
}
